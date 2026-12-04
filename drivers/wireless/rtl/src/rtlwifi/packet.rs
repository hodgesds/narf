// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/realtek/rtlwifi/. See LICENSES.md.

//! Native RTL8188EE linked-descriptor packet ownership, initially polled.
//! No host receipt implies AP acknowledgement. OWN clear is the vendor's
//! terminal host/DMA receipt; publication, RX and stop keep exact DMA owners.
use super::{
    extent, Error, Io, Memory, Phase, Prepared, RX_BASE, RX_BUFFER, RX_BYTES, TX_BASES, TX_BYTES,
};
use alloc::{boxed::Box, vec::Vec};

/// A transport operation executes inside current PCI authority, including
/// actual descriptor/payload accesses. No DMA pointer or authority escapes.
pub trait Port: Io {
    type Buffer: Memory;
    fn authority<T>(
        &self,
        active: bool,
        operation: impl FnOnce() -> Result<T, Error>,
    ) -> Result<T, Error>;
    fn allocate_packet(&self, bytes: usize) -> Result<Self::Buffer, Error>;
    fn master(&self, enabled: bool) -> Result<(), Error>;
    fn kick(&self, queue_bit: u16) -> Result<(), Error>;
    /// Separately admitted NASR3 AE endpoint policy. Unsupported adapters
    /// refuse; neither NASR1 nor NASR2 invokes this operation.
    fn prepare_rtl8723ae_aspm(
        &self,
        _enabled: bool,
    ) -> impl core::future::Future<Output = Result<(), Error>> + Send {
        core::future::ready(Err(Error::State))
    }
    /// Optional fresh qualification for this original RTL8821AE owner.
    /// The native implementation obtains the selected image identity from
    /// the retained CPU owner and latches the program before any RF effect.
    /// Generic/model ports cannot gain it merely from an antenna count.
    fn bind_rtl8821ae_coex(
        &self,
        _base: alloc::sync::Arc<super::super::rtl8821ae::envelope::Calibration>,
        _factory: &super::super::efuse::Factory,
        _permission: super::super::rtl8821ae::envelope::Permission,
        _bt: super::super::rtl8821ae::coex_program::BtIdentity,
    ) -> Result<Option<alloc::sync::Arc<super::super::rtl8821ae::coex_program::Program>>, Error>
    {
        Ok(None)
    }
    /// Historical metadata from this original owner's single inquiry, if
    /// one completed. Reading it cannot retry or admit qualification.
    fn rtl8821ae_coex_request(&self) -> Option<super::super::rtl8821ae::coex_program::Request> {
        None
    }
    /// Optional restrictive callback retaining the original native owner.
    /// None grants no stop/cleanup receipt.
    fn terminal_park(&self) -> Option<TerminalPark> {
        None
    }
    fn publication(&self) -> Result<Publication, Error> {
        Err(Error::State)
    }
}

impl<I: Port<Buffer = M>, M: Memory> Prepared<I, M> {
    pub(crate) fn rtl8821ae_coex_request(
        &self,
    ) -> Option<super::super::rtl8821ae::coex_program::Request> {
        self.io.rtl8821ae_coex_request()
    }
}
/// Owned restrictive park only; never a reset, RF restore or DMA-idle receipt.
#[derive(Clone)]
pub struct TerminalPark(alloc::sync::Arc<dyn Fn() -> Result<(), Error> + Send + Sync>);
impl core::fmt::Debug for TerminalPark {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("RtlwifiTerminalPark")
    }
}
impl TerminalPark {
    pub(crate) fn new(
        callback: alloc::sync::Arc<dyn Fn() -> Result<(), Error> + Send + Sync>,
    ) -> Self {
        Self(callback)
    }
    pub fn park(&self) -> Result<(), Error> {
        (self.0)()
    }
}
type PublicationGuard =
    dyn Fn(&mut dyn FnMut() -> Result<(), Error>) -> Result<(), Error> + Send + Sync;

/// Owned current PCI invocation, without a borrowed native owner or lock.
#[derive(Clone)]
pub struct Publication(PublicationSource);
impl core::fmt::Debug for Publication {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Rtl8188eeCurrentPublication")
    }
}
#[derive(Clone)]
enum PublicationSource {
    Guarded(alloc::sync::Arc<PublicationGuard>),
    #[cfg(feature = "builtin")]
    Native(
        narf_bus::BusDevice,
        crate::platform::capabilities::Cap<
            narf_bus::BusDeviceCap,
            crate::platform::capabilities::Write,
        >,
    ),
    /// `rtl.ko`: the bound function, whose authority the kernel's device
    /// context holds and re-validates on every export.
    #[cfg(feature = "module")]
    Native,
    #[cfg(any(test, feature = "kernel-test"))]
    Model(alloc::sync::Arc<dyn Fn() -> Result<(), Error> + Send + Sync>),
}
impl Publication {
    pub(crate) fn guarded(guard: alloc::sync::Arc<PublicationGuard>) -> Self {
        Self(PublicationSource::Guarded(guard))
    }

    #[cfg(feature = "builtin")]
    pub(crate) fn native(
        device: narf_bus::BusDevice,
        cap: crate::platform::capabilities::Cap<
            narf_bus::BusDeviceCap,
            crate::platform::capabilities::Write,
        >,
    ) -> Self {
        Self(PublicationSource::Native(device, cap))
    }
    #[cfg(feature = "module")]
    pub(crate) fn native() -> Self {
        Self(PublicationSource::Native)
    }
    #[cfg(any(test, feature = "kernel-test"))]
    pub(crate) fn model(
        check: alloc::sync::Arc<dyn Fn() -> Result<(), Error> + Send + Sync>,
    ) -> Self {
        Self(PublicationSource::Model(check))
    }
    pub(crate) fn invoke<T>(
        &self,
        operation: impl FnOnce() -> Result<T, Error>,
    ) -> Result<T, Error> {
        match &self.0 {
            PublicationSource::Guarded(guard) => {
                let mut operation = Some(operation);
                let mut result = None;
                guard(&mut || {
                    result = Some(operation.take().ok_or(Error::State)?());
                    Ok(())
                })?;
                result.ok_or(Error::State)?
            }
            #[cfg(feature = "builtin")]
            PublicationSource::Native(device, cap) => {
                narf_drivers_wireless_rtw::rtw88::pci_park::invoke(cap, || {
                    let cmd = narf_bus::pci::read_command(cap, device)
                        .map_err(|_| Error::Access(super::AccessError::Access))?;
                    let bits = narf_bus::pci::cmd::MEM_SPACE
                        | narf_bus::pci::cmd::BUS_MASTER
                        | narf_bus::pci::cmd::INTX_DISABLE;
                    if cmd == u16::MAX || cmd & bits != bits {
                        return Err(Error::State);
                    }
                    operation()
                })
                .map_err(|_| Error::Access(super::AccessError::Access))?
            }
            // The same Command test over `narf_pci_command`.
            #[cfg(feature = "module")]
            PublicationSource::Native => {
                let bits = super::super::firmware_native::cmd::MEM_SPACE
                    | super::super::firmware_native::cmd::BUS_MASTER
                    | super::super::firmware_native::cmd::INTX_DISABLE;
                let cmd = super::super::firmware_native::command()
                    .map_err(|_| Error::Access(super::AccessError::Access))?;
                if cmd == u16::MAX || cmd & bits != bits {
                    return Err(Error::State);
                }
                operation()
            }
            #[cfg(any(test, feature = "kernel-test"))]
            PublicationSource::Model(check) => {
                check()?;
                operation()
            }
        }
    }
}

pub(super) struct State<M: Memory> {
    pub(super) local: Option<[u8; 6]>,
    next: [usize; 7],
    receive: usize,
    serial: u64,
    pending: Option<Pending<M>>,
    mailbox: super::super::station_control::Mailbox,
    reserved: Option<M>,
    pub(super) qos: bool,
    pub(super) ht: bool,
    pub(super) width: Option<super::super::ht::Geometry>,
    /// RTL8821AE: the channel is the 80 MHz VHT channel (`current_chan_bw`
    /// `HT_CHANNEL_WIDTH_80`, `mac->bw_80`); `width` then holds the
    /// primary HT40 pair inside it.
    pub(super) eighty: bool,
    /// RTL8821AE VHT link: `_rtl_get_vht_highest_n_rate` for the AP (the
    /// AC_5G data `hw_rate`); `None` without a negotiated VHT peer.
    pub(super) vht_highest: Option<u8>,
    pub(super) protection: super::super::protection::Mode,
    pub(super) antenna: Option<u8>,
    /// HIMR/HIMRE/HSIMR currently carry the Linux 88EE masks.
    interrupts: bool,
    /// Firmware leisure power save (fw_current_inpsmode) is active.
    leisure: bool,
    /// RTL8821AE mailbox and receive/beacon-control cache (`packet_ae`).
    pub(super) ae: ae::State,
    /// RTL8192EE buffer-descriptor RX pointers (`rtl8192ee/packet_owner.rs`).
    pub(super) ee92: ee92::State,
    /// RTL8192CE / RTL8188CE mailbox and DM state (`rtl8192ce/packet_owner.rs`).
    pub(super) ce92: ce92::State,
    /// RTL8723BE receive/beacon-control cache, RA link and RX C2H queue
    /// (`rtl8723be/packet_owner.rs`).
    // Keep chip-specific DM/statistics out of every generic Prepared
    // move, including the cold removal/rebuild future's kernel frame.
    pub(super) be8723: Box<be8723::State>,
    /// Exact AE original calibration coex owner and shared H2C mailbox.
    pub(super) ae8723: ae8723::State,
    /// RTL8192DE chip facts, mailbox, beacon-control/RCR caches and RA link
    /// (`rtl8192de/packet_owner.rs`).
    pub(super) de92: de92::State,
    /// `sta_entry->ratr_index` of the installed `H2C_88E_RA_MASK`: DATA
    /// rate fallback is only enabled while the firmware owns this mask
    /// and the caller holds a current `NEFB` grant.
    rate_mask: Option<u8>,
    /// Reserved-page bodies of earlier associations on this claim. Each
    /// upload was proven by BCN_VALID, but its command-beacon OWN bit may
    /// stay set, so the body is only released with a quiescence proof.
    retired: Vec<M>,
}
impl<M: Memory> State<M> {
    pub(super) fn new() -> Self {
        Self {
            local: None,
            next: [0; 7],
            receive: 0,
            serial: 0,
            pending: None,
            mailbox: super::super::station_control::Mailbox::default(),
            reserved: None,
            qos: false,
            ht: false,
            width: None,
            eighty: false,
            vht_highest: None,
            protection: super::super::protection::Mode::None,
            antenna: None,
            interrupts: false,
            leisure: false,
            ae: ae::State::new(),
            ee92: ee92::State::new(),
            ce92: ce92::State::new(),
            be8723: Box::new(be8723::State::new()),
            ae8723: ae8723::State::new(),
            de92: de92::State::new(),
            rate_mask: None,
            retired: Vec::new(),
        }
    }
    pub(super) fn retain(&mut self) {
        // Published descriptors may still name the current TX allocation.
        // BME clear alone never permits releasing it at a terminal stop.
        // The SAME AE coex Box moved out of original calibration scratch.
        // Its partial RF origins/mailbox must outlive uncertain published
        // DMA even if an enclosing non-native wrapper is accidentally lost.
        core::mem::forget(self.ae8723.coex.take());
        // NBTH retains original firmware/joint caps and immutable RF/IQK/BB
        // backups until actual card/DMA terminal proof, not BME alone.
        core::mem::forget(self.be8723.tracking.take());
        core::mem::forget(self.pending.take());
        core::mem::forget(self.reserved.take());
        core::mem::forget(core::mem::take(&mut self.retired));
    }
}
struct Pending<M: Memory> {
    buffer: M,
    id: u64,
    queue: usize,
    slot: usize,
    length: usize,
    prefix: [u32; 10],
}
#[derive(Debug, PartialEq, Eq)]
pub struct Delivery {
    pub id: u64,
    /// Bytes read from the retained DMA payload after matching OWN clear.
    pub bytes: Vec<u8>,
}
#[derive(Debug, PartialEq, Eq)]
pub struct Mpdu {
    bytes: Vec<u8>,
    channel: u8,
    ht: bool,
    short_gi: bool,
    width40: bool,
    /// Native RXD DW1 PAGGR/FAGGR: this MPDU arrived inside an A-MPDU.
    aggregated: bool,
    /// `_rtl88ee_query_rxphystatus` `rx_pwdb_all` when RXD PHYST carried
    /// the 28-byte EE PHY status.
    pwdb: Option<u8>,
    antenna_mux: Option<u8>,
}
/// Consuming a rejected packet/report is progress, never a receive-idle
/// proof. Station output waits for a genuine OWN-owned next descriptor.
pub(crate) struct ReceiveStep {
    pub consumed: bool,
    pub packet: Option<Mpdu>,
}
impl Mpdu {
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
    pub fn channel(&self) -> u8 {
        self.channel
    }
    pub(super) fn ht(&self) -> bool {
        self.ht
    }
    pub(super) fn width40(&self) -> bool {
        self.width40
    }
    pub(super) fn short_gi(&self) -> bool {
        self.short_gi
    }
    /// Only the station's recipient BA owner may admit such an MPDU.
    pub(super) fn pwdb(&self) -> Option<u8> {
        self.pwdb
    }
    pub(super) fn antenna_mux(&self) -> Option<u8> {
        self.antenna_mux
    }
    pub(super) fn aggregated(&self) -> bool {
        self.aggregated
    }
}
impl narf_wireless::station_security::RawFrame for Mpdu {
    fn bytes(&self) -> &[u8] {
        &self.bytes
    }
    fn unmodified(&self) -> bool {
        true
    }
}

const OWN: u32 = 1 << 31;
const MAX_MPDU: usize = 2304;
/// `rtl8188ee_tx_fill_desc`: `set_tx_desc_max_agg_num(pdesc, 0x14)`.
const MAX_AGG_NUM: u32 = 0x14;

fn queue(frame: &[u8], local: [u8; 6], qos: bool) -> Result<(usize, u16, u8), Error> {
    if !(24..=MAX_MPDU).contains(&frame.len()) || frame[10..16] != local || frame[22] & 15 != 0 {
        return Err(Error::Packet);
    }
    let fc = u16::from_le_bytes([frame[0], frame[1]]);
    if fc & 0x9403 != 0 {
        return Err(Error::Packet); // version, fragments, order, PM.
    }
    match (fc >> 2) & 3 {
        0 if fc & 0x4300 == 0
            && (matches!((fc >> 4) & 15, 0 | 4 | 10 | 11 | 12)
                || qos
                    && (fc >> 4) & 15 == 13
                    && (frame.len() == 33 && matches!(frame[24..26], [3, 0] | [3, 1])
                        || frame.len() == 30 && frame[24..26] == [3, 2])) =>
        {
            // MGMT vector1, Linux MGNT_QUEUE6, QSLT_MGNT0x12.
            Ok((1, 1 << 6, 0x12))
        }
        // Non-QoS DATA: mac80211 skb->priority0 on BE. A Null DATA frame
        // (subtype 4, To-DS) rides BE the same way: Linux sends nullfunc
        // frames through the ordinary DATA path and `wants_report` asks
        // for a TX report on them, but this gate only ever admitted
        // subtype 0, so every Null submit died here with `Error::Packet`
        // (the 8192EE path carries its own bypass for the header-only
        // case; the 8723BE TX-report test's 30-byte Null had none).
        2 if fc & 0x03f0 == 0x0100 || fc & 0x03f0 == 0x0140 => Ok((4, 1 << 1, 0)),
        // QoS DATA TID0..7 with normal ACK, no EOSP/A-MSDU/TXOP/queue size.
        // rtl_pci_tx queues `ieee802_1d_to_ac[priority]` on its own linked
        // ring and rtl88ee `_rtl88ee_map_hwqueue_to_fwqueue` sets TXD1
        // QSEL to skb->priority (the TID). Vectors follow TX_BASES; doorbells
        // are REG_PCIE_CTRL BIT(hw_queue): BK0, BE1, VI2, VO3.
        2 if qos && fc & 0x03f0 == 0x0180 => match frame.get(24..26) {
            Some(&[tid, 0]) if tid & 0xf8 == 0 => {
                let (vector, doorbell) = access_category_queue(tid);
                Ok((vector, doorbell, tid))
            }
            _ => Err(Error::Packet),
        },
        _ => Err(Error::Packet),
    }
}

/// Linux `ieee802_1d_to_ac` followed by `_rtl_mac_to_hwqueue`: the EE
/// linked-ring vector (TX_BASES order) and its REG_PCIE_CTRL doorbell.
pub(super) const fn access_category_queue(tid: u8) -> (usize, u16) {
    match tid & 7 {
        1 | 2 => (5, 1 << 0), // BK_QUEUE0 at REG_BKQ_DESA.
        4 | 5 => (3, 1 << 2), // VI_QUEUE2 at REG_VIQ_DESA.
        6 | 7 => (2, 1 << 3), // VO_QUEUE3 at REG_VOQ_DESA.
        _ => (4, 1 << 1),     // BE_QUEUE1 at REG_BEQ_DESA.
    }
}

impl<I: Port<Buffer = M>, M: Memory> Prepared<I, M> {
    pub(crate) fn local(&self) -> Option<[u8; 6]> {
        self.packet.local
    }
    pub(crate) fn transmit_ready(&self) -> bool {
        self.phase == Phase::Running
            && self.packet.pending.is_none()
            && !self.packet.mailbox.failed
            && !self.packet.ae.mailbox.failed
            && !self.packet.ee92.mailbox.failed
            && !self.packet.ce92.mailbox.failed
            && (!self.rtl8723ae()
                || self
                    .packet
                    .ae8723
                    .coex
                    .as_ref()
                    .is_some_and(|owner| !owner.mailbox.failed))
    }
    fn rtl8821ae(&self) -> bool {
        self.chip == super::Chip::Rtl8821ae
    }
    fn rtl8192ee(&self) -> bool {
        self.chip == super::Chip::Rtl8192ee
    }
    fn rtl8192ce(&self) -> bool {
        self.chip == super::Chip::Rtl8192ce
    }
    fn rtl8723ae(&self) -> bool {
        self.chip == super::Chip::Rtl8723ae
    }
    fn rtl8723be(&self) -> bool {
        self.chip == super::Chip::Rtl8723be
    }
    fn rtl8192de(&self) -> bool {
        self.chip == super::Chip::Rtl8192de
    }
    pub(crate) async fn awake_station(&mut self) -> Result<(), Error> {
        if self.rtl8821ae() {
            return self.ae_awake_station();
        }
        if self.rtl8192ee() {
            return self.ee92_awake_station();
        }
        if self.rtl8192ce() {
            return self.ce92_awake_station();
        }
        if self.rtl8723ae() {
            return self.ae8723_awake_station();
        }
        if self.rtl8723be() {
            return self.be8723_awake_station();
        }
        if self.rtl8192de() {
            return self.de92_awake_station();
        }
        if self.phase != Phase::MacConfigured {
            return Err(Error::State);
        }
        self.phase = Phase::Failed;
        self.packet.mailbox.awake(&self.io).await?;
        self.phase = Phase::MacConfigured;
        Ok(())
    }
    pub(crate) async fn prepare_station_peer(
        &mut self,
        peer: [u8; 6],
        rates: u16,
        basic: u16,
        capability: u16,
    ) -> Result<(), Error> {
        if self.rtl8821ae() {
            return self.ae_prepare_peer(peer, rates, basic, capability);
        }
        if self.rtl8192ee() {
            return self.ee92_prepare_peer(peer, rates, basic, capability);
        }
        if self.rtl8192ce() {
            return self.ce92_prepare_peer(peer, rates, basic, capability);
        }
        if self.rtl8723ae() {
            return self.ae8723_prepare_peer(peer, rates, basic, capability);
        }
        if self.rtl8723be() {
            return self.be8723_prepare_peer(peer, rates, basic, capability);
        }
        if self.rtl8192de() {
            return self.de92_prepare_peer(peer, rates, basic, capability);
        }
        if !self.transmit_ready() || self.packet.reserved.is_some() {
            return Err(Error::State);
        }
        self.phase = Phase::Failed;
        super::super::station_control::prepare_peer(&self.io, peer, rates, basic, capability)
            .await?;
        self.phase = Phase::Running;
        Ok(())
    }
    /// Keep the command-beacon DMA body for the lifetime of this firmware
    /// claim. Its OWN bit may remain set: fresh BCN_VALID is its separate
    /// upload receipt and never retires ordinary MGMT/BE payload ownership.
    pub(crate) async fn complete_station_peer(
        &mut self,
        peer: [u8; 6],
        aid: u16,
    ) -> Result<(), Error> {
        self.complete_station_peer_admitted(peer, aid, None, |_| Ok(()))
            .await
    }
    pub(crate) async fn complete_station_peer_admitted(
        &mut self,
        peer: [u8; 6],
        aid: u16,
        admission: Option<&super::station::Admission>,
        policy: impl Fn(&Self) -> Result<(), Error>,
    ) -> Result<(), Error> {
        if self.rtl8821ae() {
            return self.ae_complete_peer(peer, aid, admission, policy).await;
        }
        if self.rtl8192ee() {
            return self.ee92_complete_peer(peer, aid, admission, policy).await;
        }
        if self.rtl8192ce() {
            return self.ce92_complete_peer(peer, aid, admission, policy).await;
        }
        if self.rtl8723ae() {
            return self
                .ae8723_complete_peer(peer, aid, admission, policy)
                .await;
        }
        if self.rtl8723be() {
            return self
                .be8723_complete_peer(peer, aid, admission, policy)
                .await;
        }
        if self.rtl8192de() {
            return self.de92_complete_peer(peer, aid, admission, policy).await;
        }
        if !self.transmit_ready() || self.packet.reserved.is_some() {
            return Err(Error::State);
        }
        let bytes = super::super::station_control::reserved_pages(
            self.local().ok_or(Error::State)?,
            peer,
            aid,
        )?;
        let mut buffer = self.io.allocate_packet(bytes.len())?;
        let address = extent(&buffer, bytes.len(), 4)?;
        let end = u64::from(address) + bytes.len() as u64;
        if self
            .tx
            .iter()
            .chain(self.receive.iter())
            .chain(self.buffers.iter())
            .any(|other| {
                u64::from(address) < other.address() + other.len() as u64 && other.address() < end
            })
        {
            return Err(Error::Address);
        }
        self.io.authority(true, || {
            buffer.write_bytes(0, &bytes)?;
            buffer.sync();
            Ok(())
        })?;
        self.packet.reserved = Some(buffer);
        self.phase = Phase::Failed;
        super::super::station_control::radio_on(&self.io)?;
        // Source core.c enables keepalive before its media/JOIN continuation.
        // The firmware still has no connected media or reserved-page location.
        self.packet
            .mailbox
            .send_admitted(&self.io, 3, &[0xff, 10], admission)
            .await?;
        if admission
            .is_some_and(|control| control.closed.load(core::sync::atomic::Ordering::Acquire))
        {
            return Err(Error::State);
        }
        super::super::station_control::associated(&self.io, aid)?;
        let cr = self.io.read8(0x101)?;
        let txq = self.io.read8(0x422)?;
        let beacon = self.io.read8(0x550)?;
        self.io.write8(0x101, cr | 1)?;
        self.io.write8(0x550, (beacon & !8) | 16)?;
        self.io.write8(0x422, txq & !64)?;
        let stale = self.io.read8(0x20a)?;
        self.io.write8(0x20a, stale | 1)?;
        if self.io.read8(0x20a)? & 1 != 0 {
            return Err(Error::Readback);
        }
        let mut prefix = [0u32; 10];
        prefix[0] = 768 | (32 << 16) | (1 << 26) | (1 << 27);
        prefix[1] = (7 << 16) | (0x10 << 8);
        prefix[3] = 1 << 31;
        prefix[4] = 1 << 8;
        prefix[7] = 768;
        prefix[8] = address;
        {
            let _publication = admission.map(|control| control.publication.lock());
            if admission
                .is_some_and(|control| control.closed.load(core::sync::atomic::Ordering::Acquire))
            {
                return Err(Error::State);
            }
            policy(self)?;
            let ring = &mut self.tx[0];
            // A rejoin reuses the command-beacon descriptor whose previous
            // upload BCN_VALID already proved (Linux rtl_cmd_send_packet
            // reuses BEACON_QUEUE descriptor 0 the same way).
            let proven = !self.packet.retired.is_empty();
            self.io.authority(true, || {
                ring.sync();
                if ring.read32(0)? & OWN != 0 && !proven {
                    return Err(Error::Descriptor);
                }
                for (index, value) in prefix.into_iter().enumerate() {
                    ring.write32(index * 4, value)?;
                }
                ring.sync();
                ring.write32(0, prefix[0] | OWN)?;
                ring.sync();
                Ok(())
            })?;
            self.io.kick(1 << 4)?;
        }
        self.packet
            .mailbox
            .send_admitted(&self.io, 0, &[4, 2, 3, 0, 0], admission)
            .await?;
        let mut complete = false;
        for _ in 0..100 {
            if admission
                .is_some_and(|control| control.closed.load(core::sync::atomic::Ordering::Acquire))
            {
                return Err(Error::State);
            }
            super::super::station_control::radio_on(&self.io)?;
            let status = self.io.read8(0x20a)?;
            if status == 255 {
                return Err(Error::Access(super::AccessError::Gone));
            }
            if status & 1 != 0 {
                complete = true;
                break;
            }
            self.io.delay_us(10).await;
        }
        if !complete {
            return Err(Error::CommandTimeout);
        }
        self.io.write8(0x20a, 1)?;
        self.io.write8(0x550, (beacon | 8) & !16)?;
        if txq & 64 != 0 {
            self.io.write8(0x422, txq)?;
        }
        self.io.write8(0x101, cr & !1)?;
        if self.io.read8(0x20a)? & 1 != 0
            || self.io.read8(0x101)? != cr & !1
            || self.io.read8(0x550)? != (beacon | 8) & !16
            || self.io.read8(0x422)? != txq
        {
            return Err(Error::Readback);
        }
        policy(self)?;
        self.packet
            .mailbox
            .send_admitted(&self.io, 1, &[1], admission)
            .await?;
        if admission
            .is_some_and(|control| control.closed.load(core::sync::atomic::Ordering::Acquire))
        {
            return Err(Error::State);
        }
        self.phase = Phase::Running;
        Ok(())
    }
    /// `sta_entry->ratr_index` of the installed RA mask, if any.
    pub(crate) fn rate_mask(&self) -> Option<u8> {
        self.packet.rate_mask
    }
    /// Linux `rtl88ee_update_hal_rate_mask`: `H2C_88E_RA_MASK` (0x84) with
    /// the 5-byte mask, then `_rtl88ee_set_bcn_ctrl_reg(BIT(3), 0)`. Only a
    /// running, awake owner (the watchdog skips the refresh in LPS) may
    /// hand rate selection to the firmware; a mailbox failure is terminal.
    pub(crate) async fn install_rate_mask(
        &mut self,
        payload: [u8; 5],
        admission: Option<&super::station::Admission>,
    ) -> Result<(), Error> {
        if self.rtl8821ae()
            || self.rtl8192ee()
            || self.rtl8192ce()
            || self.rtl8723be()
            || self.rtl8723ae()
            || self.rtl8192de()
            || !self.transmit_ready()
            || self.packet.leisure
            || self.packet.local.is_none()
        {
            return Err(Error::State);
        }
        self.phase = Phase::Failed;
        super::super::station_control::radio_on(&self.io)?;
        self.packet
            .mailbox
            .send_admitted(
                &self.io,
                super::super::rate_adaptive::H2C_RA_MASK,
                &payload,
                admission,
            )
            .await?;
        let beacon = self.io.read8(0x550)?;
        self.io.write8(0x550, beacon | 8)?;
        if self.io.read8(0x550)? != beacon | 8 {
            return Err(Error::Readback);
        }
        self.packet.rate_mask = Some(payload[3] >> 4);
        self.phase = Phase::Running;
        Ok(())
    }
    /// 8821AE `rtl8821ae_update_hal_rate_mask` (`H2C_8821AE_RA_MASK`, 7
    /// bytes from [`super::super::rtl8821ae::h2c::rate_mask`]).
    pub(crate) async fn install_rtl8821ae_rate_mask(
        &mut self,
        payload: [u8; 7],
        admission: Option<&super::station::Admission>,
    ) -> Result<(), Error> {
        if !self.rtl8821ae() {
            return Err(Error::State);
        }
        self.ae_install_rate_mask(payload, admission).await
    }
    /// 8192EE `rtl92ee_update_hal_rate_mask` (`H2C_92E_RA_MASK`) for `peer`
    /// at DM `level`, bounded by the permission's `admitted` rates
    /// (`packet_owner.rs::ee92_install_rate_mask`). Records the RA link the
    /// watchdog refreshes and the `ratr_index` the data descriptors carry.
    pub(crate) async fn install_rtl8192ee_rate_mask(
        &mut self,
        peer: super::super::rtl8192ee::h2c::Peer,
        bw40: bool,
        level: u8,
        admitted: u32,
    ) -> Result<(), Error> {
        if !self.rtl8192ee() {
            return Err(Error::State);
        }
        self.ee92_install_rate_mask(peer, bw40, level, admitted)
            .await?;
        self.packet.rate_mask = self.packet.ee92.link.map(|(_, _, index)| index);
        Ok(())
    }
    /// 8192CE / 8188CE `rtl92ce_update_hal_rate_mask` (`H2C_RA_MASK`) for
    /// `peer` at DM `level`, bounded by the permission's `admitted` rates
    /// (`packet_owner.rs::ce92_install_rate_mask`). Records the
    /// `ratr_index` the data descriptors carry.
    pub(crate) async fn install_rtl8192ce_rate_mask(
        &mut self,
        peer: super::super::rtl8192ce::h2c::Peer,
        bw40: bool,
        level: u8,
        admitted: u32,
    ) -> Result<(), Error> {
        if !self.rtl8192ce() {
            return Err(Error::State);
        }
        self.ce92_install_rate_mask(peer, bw40, level, admitted)
            .await?;
        self.packet.rate_mask = self.packet.ce92.link.map(|(_, _, index)| index);
        Ok(())
    }
    /// AE firmware RA; its selected NASR1/2 grant bounds every fallback.
    pub(crate) async fn install_rtl8723ae_rate_mask(
        &mut self,
        peer: super::super::rtl8723ae::h2c::Peer,
        level: u8,
    ) -> Result<(), Error> {
        if !self.rtl8723ae() {
            return Err(Error::State);
        }
        let admitted = self
            .ae8723
            .as_ref()
            .ok_or(Error::State)?
            .grant
            .permission()
            .admitted_rates() as u32;
        self.ae8723_install_rate_mask(peer, false, level, admitted)
            .await?;
        self.packet.rate_mask = self.packet.ae8723.link.map(|(_, _, index)| index);
        Ok(())
    }
    /// 8723BE `rtl8723be_update_hal_rate_mask` (`H2C_8723B_RA_MASK`) for
    /// `peer` at DM `level`, bounded by the `NAPC` permission's admitted
    /// rates (`rtl8723be/packet_owner.rs::be8723_install_rate_mask`).
    pub(crate) async fn install_rtl8723be_rate_mask(
        &mut self,
        peer: super::super::rtl8723be::h2c::Peer,
        bw40: bool,
        level: u8,
    ) -> Result<(), Error> {
        if !self.rtl8723be() {
            return Err(Error::State);
        }
        self.be8723_install_rate_mask(peer, bw40, level, true).await
    }
    /// 8192DE `rtl92d_update_hal_rate_mask` (`H2C_RA_MASK`) for `peer` at
    /// DM `level`, bounded by the `N92D` permission's admitted rates
    /// (`rtl8192de/packet_owner.rs::de92_install_rate_mask`).
    pub(crate) async fn install_rtl8192de_rate_mask(
        &mut self,
        peer: super::super::rtl8192de::h2c::Peer,
        bw40: bool,
        level: u8,
    ) -> Result<(), Error> {
        if !self.rtl8192de() {
            return Err(Error::State);
        }
        self.de92_install_rate_mask(peer, bw40, level).await
    }
    /// 8723BE composed watchdog step (`be8723_dm_watchdog`). Returns
    /// whether the RA mask was refreshed.
    pub(crate) async fn rtl8723be_dm_watchdog(
        &mut self,
        undec_sm_pwdb: i64,
        now_ms: u64,
    ) -> Result<bool, Error> {
        if !self.rtl8723be() {
            return Err(Error::State);
        }
        self.be8723_dm_watchdog(undec_sm_pwdb, now_ms).await
    }
    /// 8192CE / 8188CE composed `rtl92c_dm_watchdog` step
    /// (`packet_owner.rs::ce92_dm_watchdog`).
    pub(crate) fn rtl8192ce_dm_watchdog(&mut self, undec_sm_pwdb: i64) -> Result<bool, Error> {
        if !self.rtl8192ce() {
            return Err(Error::State);
        }
        self.ce92_dm_watchdog(undec_sm_pwdb)
    }
    /// 8192DE composed `rtl92d_dm_watchdog` step
    /// (`packet_owner.rs::de92_dm_watchdog`). Returns whether the TX
    /// power level was re-programmed (the RA mask is never refreshed).
    pub(crate) async fn rtl8192de_dm_watchdog(
        &mut self,
        undec_sm_pwdb: i64,
    ) -> Result<bool, Error> {
        if !self.rtl8192de() {
            return Err(Error::State);
        }
        self.de92_dm_watchdog(undec_sm_pwdb).await
    }
    /// 8192EE composed `rtl92ee_dm_watchdog` step
    /// (`packet_owner.rs::ee92_dm_watchdog`). Returns whether the RA mask
    /// was refreshed.
    pub(crate) async fn rtl8192ee_dm_watchdog(
        &mut self,
        undec_sm_pwdb: i64,
        admitted: u32,
    ) -> Result<bool, Error> {
        if !self.rtl8192ee() {
            return Err(Error::State);
        }
        let refreshed = self.ee92_dm_watchdog(undec_sm_pwdb, admitted).await?;
        self.packet.rate_mask = self.packet.ee92.link.map(|(_, _, index)| index);
        Ok(refreshed)
    }
    /// RTL8821AE: the latest C2H TX report matched to its frame.
    pub(crate) fn take_rtl8821ae_tx_report(&mut self) -> Option<ae::TxReport> {
        if !self.rtl8821ae() {
            return None;
        }
        self.ae_take_tx_report()
    }
    /// RTL8821AE: every `SPE_RPT` request has its C2H report.
    pub(crate) fn rtl8821ae_tx_reports_settled(&self) -> bool {
        !self.rtl8821ae() || self.ae_tx_reports_settled()
    }
    /// RTL8723BE: the latest C2H TX report matched to its frame
    /// (`rtl_tx_report_handler` in `be8723_service_c2h`).
    pub(crate) fn take_rtl8723be_tx_report(&mut self) -> Option<ae::TxReport> {
        if !self.rtl8723be() {
            return None;
        }
        self.packet.be8723.report.take()
    }
    /// RTL8723BE: every `SPE_RPT` request has its C2H report
    /// (`rtl_check_tx_report_acked` without the 3 s timeout, which the
    /// caller's deadline owns).
    pub(crate) fn rtl8723be_tx_reports_settled(&self) -> bool {
        !self.rtl8723be() || self.packet.be8723.reports.all_acked()
    }
    /// RTL8821AE: firmware RA's current rate (`DESC_RATE*`) from C2H.
    pub(crate) fn rtl8821ae_ra_rate(&self) -> Option<u8> {
        if !self.rtl8821ae() {
            return None;
        }
        self.ae_ra_rate()
    }
    /// RTL8821AE: apply a pending RA report (`rtl8821ae_dm_update_init_rate`).
    pub(crate) fn update_rtl8821ae_init_rate(&mut self) -> Result<bool, Error> {
        if !self.rtl8821ae() {
            return Err(Error::State);
        }
        self.ae_update_init_rate()
    }
    /// True while the firmware is in leisure power save.
    pub(crate) fn leisure(&self) -> bool {
        self.packet.leisure
    }
    /// Linux `rtl_lps_set_psmode(EAUTOPS)` → HW_VAR_FW_LPS_ACTION(true):
    /// only a running, idle owner may hand the radio to firmware LPS.
    pub(crate) async fn enter_leisure(&mut self) -> Result<(), Error> {
        if self.rtl8821ae() {
            return self.ae_enter_leisure().await;
        }
        if self.rtl8192ee() {
            return self.ee92_enter_leisure().await;
        }
        if self.rtl8192ce() {
            return self.ce92_enter_leisure().await;
        }
        if self.rtl8723ae() {
            return self.ae8723_enter_leisure().await;
        }
        if self.rtl8723be() {
            return self.be8723_enter_leisure().await;
        }
        if self.rtl8192de() {
            return self.de92_enter_leisure().await;
        }
        if !self.transmit_ready() || self.packet.leisure || self.packet.local.is_none() {
            return Err(Error::State);
        }
        self.phase = Phase::Failed;
        self.packet.mailbox.doze(&self.io).await?;
        self.packet.leisure = true;
        self.phase = Phase::Running;
        Ok(())
    }
    /// Linux `rtl_lps_set_psmode(EACTIVE)` → HW_VAR_FW_LPS_ACTION(false):
    /// `_rtl88ee_fwlps_leave` RPWM ALL_ON then H2C FW_PS_ACTIVE_MODE.
    pub(crate) async fn leave_leisure(&mut self) -> Result<(), Error> {
        if self.rtl8821ae() {
            return self.ae_leave_leisure().await;
        }
        if self.rtl8192ee() {
            return self.ee92_leave_leisure().await;
        }
        if self.rtl8192ce() {
            return self.ce92_leave_leisure().await;
        }
        if self.rtl8723ae() {
            return self.ae8723_leave_leisure().await;
        }
        if self.rtl8723be() {
            return self.be8723_leave_leisure().await;
        }
        if self.rtl8192de() {
            // `de92_enter_leisure` never enters firmware LPS
            // (`fwctrl_lps = false`), so there is nothing to leave.
            return Err(Error::State);
        }
        if self.phase != Phase::Running || !self.packet.leisure {
            return Err(Error::State);
        }
        self.phase = Phase::Failed;
        self.packet.mailbox.awake(&self.io).await?;
        self.packet.leisure = false;
        self.phase = Phase::Running;
        Ok(())
    }
    /// Linux `rtl_op_bss_info_changed(BSS_CHANGED_ASSOC)` with `!assoc` on a
    /// live owner: leave LPS, `HW_VAR_H2C_FW_JOINBSSRPT(RT_MEDIA_DISCONNECT)`,
    /// then the disconnected MSR/BSSID/AID/RCR/BCN_CTRL state
    /// (`rtl88ee_set_network_type(NO_LINK)` and `HW_VAR_BSSID` zero). DMA,
    /// rings and interrupts stay live (Linux never stops the PCI engines on
    /// disassociation); an in-flight frame is first retired by its host
    /// receipt (`rejoinable`). The firmware RA mask and the per-association
    /// QoS/HT TXD profile are withdrawn; the reserved-page body is retired,
    /// not freed. Any failure is terminal for the owner.
    pub(crate) async fn leave_station_peer(&mut self) -> Result<(), Error> {
        if self.phase != Phase::Running || self.packet.pending.is_some() {
            return Err(Error::State);
        }
        self.packet
            .retired
            .try_reserve(1)
            .map_err(|_| Error::Memory)?;
        let mut terminal = self
            .rtl8821ae_full_coex()
            .then(|| ae::CoexAttempt::new(&self.io));
        if self.rtl8821ae_full_coex() {
            self.ae_coex_leave_peer().await?;
        }
        self.phase = Phase::Failed;
        if self.rtl8821ae() {
            self.ae_disconnected().await?;
        } else if self.rtl8192ee() {
            self.ee92_disconnected().await?;
        } else if self.rtl8192ce() {
            self.ce92_disconnected().await?;
        } else if self.rtl8723ae() {
            self.ae8723_disconnected().await?;
        } else if self.rtl8723be() {
            self.be8723_disconnected().await?;
        } else if self.rtl8192de() {
            self.de92_disconnected().await?;
        } else {
            if core::mem::take(&mut self.packet.leisure) {
                self.packet.mailbox.awake(&self.io).await?;
            }
            self.packet.mailbox.send(&self.io, 1, &[0]).await?;
            super::super::station_control::disconnected(&self.io)?;
        }
        self.packet.rate_mask = None;
        self.packet.qos = false;
        self.packet.ht = false;
        self.packet.vht_highest = None;
        if let Some(reserved) = self.packet.reserved.take() {
            self.packet.retired.push(reserved);
        }
        self.phase = Phase::Running;
        if let Some(terminal) = &mut terminal {
            terminal.complete();
        }
        Ok(())
    }
    /// A running owner whose last frame has its host receipt may leave the
    /// peer without stopping DMA. A frame still owned by the device (no
    /// receipt) keeps the terminal `disconnect_station_peer` path.
    pub(crate) fn rejoinable(&mut self) -> bool {
        if self.phase != Phase::Running {
            return false;
        }
        if self.packet.pending.is_some() && self.poll_delivery().is_err() {
            return false;
        }
        self.phase == Phase::Running && self.packet.pending.is_none()
    }
    /// The RTL8821AE H2C box state, handed to the parked WoWLAN firmware
    /// owner after `wow_card_disable`.
    pub(crate) fn take_ae_mailbox(&mut self) -> super::super::rtl8821ae::h2c::Mailbox {
        core::mem::take(&mut self.packet.ae.mailbox)
    }
    /// RTL8821AE only: the WoWLAN `rtl8821ae_card_disable` branch
    /// (`packet_ae.rs::ae_wow_card_disable`).
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn wow_card_disable(
        &mut self,
        config: &narf_wireless::WowlanConfig,
        image: &[u8],
        bssid: [u8; 6],
        aid: u16,
        pairwise: u8,
        group: u8,
        policy: impl Fn(&Self) -> Result<(), Error>,
    ) -> Result<(), Error> {
        if !self.rtl8821ae() || self.phase != Phase::Running {
            return Err(Error::State);
        }
        self.ae_wow_card_disable(config, image, bssid, aid, pairwise, group, policy)
            .await
    }
    pub(crate) async fn disconnect_station_peer(&mut self) -> Result<(), Error> {
        if !matches!(self.phase, Phase::Running | Phase::Failed) {
            return Err(Error::State);
        }
        // Normal notifications precede cleanup's terminal phase. A failed
        // controller is never revived to replay its RF/LPS program.
        let coex = if self.phase == Phase::Running && self.rtl8821ae_full_coex() {
            self.ae_coex_before_disconnect().await
        } else {
            Ok(())
        };
        self.phase = Phase::Failed;
        if self.rtl8821ae()
            || self.rtl8192ee()
            || self.rtl8192ce()
            || self.rtl8723be()
            || self.rtl8723ae()
            || self.rtl8192de()
        {
            let report = if self.rtl8821ae() {
                self.ae_disconnected().await
            } else if self.rtl8192ee() {
                self.ee92_disconnected().await
            } else if self.rtl8723ae() {
                self.ae8723_disconnected().await
            } else if self.rtl8723be() {
                self.be8723_disconnected().await
            } else if self.rtl8192de() {
                self.de92_disconnected().await
            } else {
                self.ce92_disconnected().await
            };
            let stopped = self.stop_packets();
            if stopped.is_ok() {
                let _ = self.quiesce().await;
            }
            return coex.and(report).and(stopped);
        }
        // mac80211 disassociation leaves PS before the join report clears.
        let awake = if core::mem::take(&mut self.packet.leisure) {
            self.packet.mailbox.awake(&self.io).await
        } else {
            Ok(())
        };
        let report = match awake {
            Ok(()) => self.packet.mailbox.send(&self.io, 1, &[0]).await,
            Err(error) => Err(error),
        };
        let mac = super::super::station_control::disconnected(&self.io);
        let stopped = self.stop_packets();
        if stopped.is_ok() {
            // A missing idle proof keeps every mapping retained; it never
            // turns a completed disconnect into a failure.
            let _ = self.quiesce().await;
        }
        report.and(mac).and(stopped)
    }
    /// Removal (`rtl_op_stop` → `rtl_pci_stop` → `rtl88ee_card_disable`):
    /// stop a not-yet-stopped owner, then run the card-disable quiescence
    /// proof. True when the owner may be dropped with its DMA released
    /// (never published, or proven idle); false keeps every mapping pinned.
    pub(crate) async fn retire(&mut self) -> bool {
        if !self.published {
            return true;
        }
        if self.phase == Phase::Running && self.rtl8821ae_full_coex() {
            // Always attempt the independent restrictive gates after an
            // error. Only real quiescence below permits DMA reclamation.
            let _ = self
                .ae_coex_notify(super::super::rtl8821ae::coex_runtime::Notify::Halt)
                .await;
        }
        if self.phase != Phase::Stopped && self.stop_packets().is_err() {
            return false;
        }
        self.quiesce().await.is_ok()
    }
    /// True once `quiesce` proved the stopped rings idle; Drop then
    /// releases every DMA allocation instead of retaining it.
    pub(crate) fn reclaimable(&self) -> bool {
        self.phase == Phase::Stopped && !self.published
    }
    /// Card-disable DMA quiescence proof for a stopped owner (Linux
    /// `rtl88ee_card_disable` → `_rtl88ee_poweroff_adapter` and
    /// `RTL8188EE_TRANS_ACT_TO_LPS`): with TX paused (REG_TXPAUSE 0x522 =
    /// 0xff), host TX DMA stopped (REG_PCIE_CTRL_REG+1 0x301 = 0xff) and
    /// bus mastering cleared by `stop_packets`, poll 0x5f8..0x5fb (TX packet
    /// buffer empty: "should be zero if no packet is transmitting", pwrseq
    /// polling, 5000 x 10 us) and REG_RXDMA_CONTROL 0x286 BIT(1) RXDMA_IDLE
    /// (100 x 10 us). Linux continues after an RXDMA timeout; here a
    /// timeout leaves every mapping retained. Success is the retirement
    /// proof that allows the published rings and buffers to be unmapped.
    pub(crate) async fn quiesce(&mut self) -> Result<(), Error> {
        if self.rtl8192ee() {
            return self.ee92_quiesce().await;
        }
        if self.rtl8192ce() {
            return self.ce92_quiesce().await;
        }
        if self.rtl8723ae() {
            return self.ae8723_quiesce().await;
        }
        if self.rtl8723be() {
            return self.be8723_quiesce().await;
        }
        if self.rtl8192de() {
            return self.de92_quiesce().await;
        }
        if self.phase != Phase::Stopped || !self.published {
            return Err(Error::State);
        }
        if self.io.read8(0x522)? != 0xff || self.io.read8(0x301)? != 0xff {
            return Err(Error::Readback);
        }
        let mut empty = false;
        for _ in 0..5000 {
            let mut busy = false;
            for reg in 0x5f8..=0x5fb {
                let value = self.io.read8(reg)?;
                if value == 0xff && reg == 0x5f8 && self.io.read32(0x5f8)? == u32::MAX {
                    return Err(Error::Access(super::AccessError::Gone));
                }
                busy |= value != 0;
            }
            if !busy {
                empty = true;
                break;
            }
            self.io.delay_us(10).await;
        }
        if !empty {
            return Err(Error::PacketTimeout);
        }
        let mut idle = false;
        for _ in 0..100 {
            if self.io.read8(0x286)? & 2 != 0 {
                idle = true;
                break;
            }
            self.io.delay_us(10).await;
        }
        if !idle {
            return Err(Error::PacketTimeout);
        }
        self.published = false;
        Ok(())
    }
    /// Open the already owned native rings. The one-shot operational MAC,
    /// factory IQ/LC calibration and opaque channel/power grant are required.
    /// Device interrupts remain masked; no native netdev is raised here.
    pub(crate) fn start_packets(&mut self) -> Result<(), Error> {
        if self.rtl8821ae() {
            return self.ae_start_packets();
        }
        if self.rtl8192ee() {
            return self.ee92_start_packets();
        }
        if self.rtl8192ce() {
            return self.ce92_start_packets();
        }
        if self.rtl8723ae() {
            return self.ae8723_start_packets();
        }
        if self.rtl8723be() {
            return self.be8723_start_packets();
        }
        if self.rtl8192de() {
            return self.de92_start_packets();
        }
        if self.phase != Phase::MacConfigured
            || self.packet.local.is_none()
            || self.permission.is_none()
        {
            return Err(Error::State);
        }
        self.phase = Phase::Failed;
        self.io.authority(false, || self.validate_rings())?;
        super::super::radio::parked(&self.io).map_err(Error::Radio)?;
        if self.io.read32(0x608)? != super::super::packet_mac::RCR
            || self.io.read32(0x604)? != super::super::packet_mac::TCR
            || self.io.read8(0x680)? != 0
        {
            return Err(Error::Readback);
        }
        self.io.master(true)?;
        // Linux init_mac CR2ff then CR+1=06. DMA remains independently
        // stopped until the complete owned descriptor/MAC state is ready.
        self.io.write_bytes(0x100, &[0xff, 6])?;
        self.io.write8(0x301, 0)?;
        self.io.write8(0x522, 0)?;
        if self.io.read8(0x100)? != 0xff
            || self.io.read8(0x101)? != 6
            || self.io.read8(0x301)? != 0
            || self.io.read32(0xb0)? != 0
            || self.io.read32(0xb8)? != 0
        {
            return Err(Error::Readback);
        }
        self.phase = Phase::Running;
        Ok(())
    }
    /// True while the Linux 88EE masks are programmed (IRQ profile).
    pub(crate) fn interrupts_enabled(&self) -> bool {
        self.packet.interrupts
    }
    /// Linux `rtl88ee_enable_interrupt`: HIMR/HIMRE = irq_mask[0]/[1],
    /// clear firmware-notified C2H events (REG_C2HEVT_CLEAR = 0) so the
    /// firmware keeps scheduling commands, then HSIMR = sys_irq_mask. Only
    /// a running owner whose vector is bound may unmask; the polling
    /// fallback keeps every mask clear.
    pub(crate) fn enable_interrupts(&mut self) -> Result<(), Error> {
        use super::super::irq::*;
        if self.rtl8821ae() {
            return self.ae_enable_interrupts();
        }
        if self.rtl8192ee() {
            return self.ee92_enable_interrupts();
        }
        if self.rtl8192ce() {
            return self.ce92_enable_interrupts();
        }
        if self.rtl8723ae() {
            return self.ae8723_enable_interrupts();
        }
        if self.rtl8723be() {
            return self.be8723_enable_interrupts();
        }
        if self.rtl8192de() {
            return self.de92_enable_interrupts();
        }
        if self.phase != Phase::Running || self.packet.interrupts {
            return Err(Error::State);
        }
        self.phase = Phase::Failed;
        self.io.authority(true, || Ok(()))?;
        self.io.write32(0xb0, IRQ_MASK0_88E)?;
        self.io.write32(0xb8, IRQ_MASK1_88E)?;
        self.packet.interrupts = true;
        self.io.write8(REG_C2HEVT_CLEAR_88E, 0)?;
        self.io.write32(REG_HSIMR_88E, SYS_IRQ_MASK_88E)?;
        if self.io.read32(0xb0)? != IRQ_MASK0_88E
            || self.io.read32(0xb8)? != IRQ_MASK1_88E
            || self.io.read32(REG_HSIMR_88E)? != SYS_IRQ_MASK_88E
        {
            return Err(Error::Readback);
        }
        self.phase = Phase::Running;
        Ok(())
    }
    /// Linux `rtl88ee_disable_interrupt` (HIMR/HIMRE = IMR_DISABLED). Used
    /// when the bound vector is withdrawn while the owner keeps polling.
    pub(crate) fn disable_interrupts(&mut self) -> Result<(), Error> {
        if self.rtl8723ae() {
            return self.ae8723_disable_interrupts();
        }
        if self.rtl8192ce() {
            return self.ce92_disable_interrupts();
        }
        if self.rtl8192de() {
            return self.de92_disable_interrupts();
        }
        self.packet.interrupts = false;
        self.io.write32(0xb0, 0)?;
        self.io.write32(0xb8, 0)?;
        if self.io.read32(0xb0)? != 0 || self.io.read32(0xb8)? != 0 {
            return Err(Error::Readback);
        }
        Ok(())
    }
    /// One `_rtl_pci_interrupt` bottom-half pass: mask (disable_interrupt),
    /// `rtl88ee_interrupt_recognized` W1C of HISR/HISRE under irq_mask,
    /// `_rtl_pci_hs_interrupt` HSISR W1C when IMR_HSISR_IND_ON_INT is set,
    /// then unmask (enable_interrupt). RX/TX ring service follows in the
    /// caller's existing ring walk, exactly where Linux calls
    /// `_rtl_pci_rx_interrupt`/`_rtl_pci_tx_isr`. An all-ones status means
    /// the function vanished and is terminal.
    pub(crate) fn recognize_interrupts(&mut self) -> Result<super::super::irq::Recognized, Error> {
        use super::super::irq::*;
        if self.rtl8821ae() {
            return self.ae_recognize_interrupts();
        }
        if self.rtl8192ee() {
            return self.ee92_recognize_interrupts();
        }
        if self.rtl8192ce() {
            return self.ce92_recognize_interrupts();
        }
        if self.rtl8723ae() {
            return self.ae8723_recognize_interrupts();
        }
        if self.rtl8723be() {
            return self.be8723_recognize_interrupts();
        }
        if self.rtl8192de() {
            return self.de92_recognize_interrupts();
        }
        if self.phase != Phase::Running || !self.packet.interrupts {
            return Err(Error::State);
        }
        self.phase = Phase::Failed;
        self.io.write32(0xb0, 0)?;
        self.io.write32(0xb8, 0)?;
        let raw = self.io.read32(0xb4)?;
        if raw == u32::MAX {
            return Err(Error::Access(super::AccessError::Gone));
        }
        let inta = raw & IRQ_MASK0_88E;
        self.io.write32(0xb4, inta)?;
        let intb = self.io.read32(0xbc)? & IRQ_MASK1_88E;
        self.io.write32(0xbc, intb)?;
        if inta & IMR_HSISR_IND_ON_INT != 0 {
            let hsisr = self.io.read8(REG_HSISR_88E)?;
            self.io
                .write8(REG_HSISR_88E, hsisr | SYS_IRQ_MASK_88E as u8)?;
        }
        self.io.write32(0xb0, IRQ_MASK0_88E)?;
        self.io.write32(0xb8, IRQ_MASK1_88E)?;
        self.phase = Phase::Running;
        Ok(Recognized { inta, intb })
    }
    fn validate_rings(&self) -> Result<(), Error> {
        for (queue, ring) in self.tx.iter().enumerate() {
            ring.sync();
            let base = extent(ring, self.depth * TX_BYTES, 256)?;
            if self.io.read32(TX_BASES[queue])? != base {
                return Err(Error::Readback);
            }
            for slot in 0..self.depth {
                if ring.read32(slot * TX_BYTES)? & OWN != 0
                    || ring.read32(slot * TX_BYTES + 40)?
                        != base + (((slot + 1) % self.depth) * TX_BYTES) as u32
                    || ring.read32(slot * TX_BYTES + 44)? != 0
                {
                    return Err(Error::Descriptor);
                }
            }
        }
        let receive = self.receive.as_ref().ok_or(Error::State)?;
        receive.sync();
        if self.io.read32(RX_BASE)? != extent(receive, self.depth * RX_BYTES, 256)? {
            return Err(Error::Readback);
        }
        for (slot, buffer) in self.buffers.iter().enumerate() {
            let end = if slot + 1 == self.depth { 1 << 30 } else { 0 };
            if receive.read32(slot * RX_BYTES)? != RX_BUFFER as u32 | OWN | end
                || receive.read32(slot * RX_BYTES + 24)? != extent(buffer, RX_BUFFER, 4)?
                || receive.read32(slot * RX_BYTES + 28)? != 0
            {
                return Err(Error::Descriptor);
            }
        }
        Ok(())
    }
    /// One outstanding native frame is retained across all active queues.
    /// A free descriptor alone cannot substitute a different pending payload.
    pub(crate) fn submit(&mut self, frame: &[u8], rate: u8) -> Result<u64, Error> {
        self.submit_aggregate(frame, rate, None, false, false)
    }
    /// `submit` with `rtl8188ee_tx_fill_desc` aggregation fields for QoS
    /// DATA to an HT station: `aggregate = (ampdu_density, ampdu)` sets
    /// TXD DW2 AMPDU_DENSITY and, for an `IEEE80211_TX_CTL_AMPDU` frame,
    /// DW2 AGG_EN + DW6 MAX_AGG_NUM 0x14. `adaptive` marks ordinary DATA
    /// (Linux `rtl_get_tcb_desc` with a non-zero rix) under a current
    /// separately signed `NEFB` fallback grant (checked by the caller):
    /// once the firmware owns an RA mask, TXD DW1 RATE_ID = `ratr_index`
    /// and DW4 DISDATAFB is clear (`rtl88ee_tx_fill_desc`), so the firmware
    /// falls back from the highest rate (USE_RATE stays set: 88EE forces
    /// use_driver_rate). Otherwise the frame keeps USE_RATE + DISFB.
    pub(crate) fn submit_aggregate(
        &mut self,
        frame: &[u8],
        rate: u8,
        aggregate: Option<(u8, bool)>,
        adaptive: bool,
        short_gi: bool,
    ) -> Result<u64, Error> {
        if self.rtl8821ae() {
            return self.ae_submit(frame, rate, aggregate, adaptive, short_gi);
        }
        if self.rtl8192ee() {
            return self.ee92_submit(frame, rate, aggregate, adaptive, short_gi);
        }
        if self.rtl8192ce() {
            return self.ce92_submit(frame, rate, aggregate, adaptive, short_gi);
        }
        if self.rtl8723ae() {
            return self.ae8723_submit(frame, rate, aggregate, adaptive, short_gi);
        }
        if self.rtl8723be() {
            return self.be8723_submit(frame, rate, aggregate, adaptive, short_gi);
        }
        if self.rtl8192de() {
            return self.de92_submit(frame, rate, aggregate, adaptive, short_gi);
        }
        if self.phase != Phase::Running || self.packet.pending.is_some() {
            return Err(Error::State);
        }
        if aggregate.is_some_and(|(density, _)| density > 7)
            || aggregate.is_some() && !(self.packet.ht && frame.first() == Some(&0x88))
        {
            return Err(Error::Packet);
        }
        // rtl8188ee/trx.c selects use_shortgi only above DESC92C_RATEMCS0.
        // Legacy/management/control frames and the MCS0 source case retain
        // the existing long-GI/long-preamble form. SGI fallback needs its own
        // signed continuation; NEFB v1 does not cover mixed-GI retries.
        if short_gi
            && !(self.packet.ht
                && (13..=19).contains(&rate)
                && frame.first() == Some(&0x88)
                && !adaptive)
        {
            return Err(Error::Packet);
        }
        if rate > 11
            && !(self.packet.ht && (12..=19).contains(&rate) && frame.first() == Some(&0x88))
        {
            return Err(Error::Packet);
        }
        let (queue, poll, selector) = queue(
            frame,
            self.packet.local.ok_or(Error::State)?,
            self.packet.qos,
        )?;
        let id = self.packet.serial.checked_add(1).ok_or(Error::State)?;
        let mut buffer = self.io.allocate_packet(frame.len())?;
        let address = extent(&buffer, frame.len(), 4)?;
        let end = u64::from(address) + frame.len() as u64;
        if self
            .tx
            .iter()
            .chain(self.receive.iter())
            .chain(self.buffers.iter())
            .any(|other| {
                u64::from(address) < other.address() + other.len() as u64 && other.address() < end
            })
        {
            return Err(Error::Address);
        }
        let slot = self.packet.next[queue];
        let mut prefix = [0; 10];
        prefix[0] = frame.len() as u32 | (32 << 16) | (1 << 26) | (1 << 27);
        let destination = if (2..=5).contains(&queue) {
            &frame[16..22]
        } else {
            &frame[4..10]
        };
        if destination[0] & 1 != 0 {
            prefix[0] |= 1 << 24;
        }
        prefix[1] = u32::from(selector) << 8; // MACID0, rateID0, security0.
        prefix[3] = u32::from(u16::from_le_bytes([frame[22], frame[23]]) >> 4) << 16;
        prefix[4] = (1 << 8) | (1 << 10); // forced checked rate, no fallback/BW/SGI/AGG.
        if let Some(index) = self
            .packet
            .rate_mask
            .filter(|_| adaptive && frame[0] & 0x0c == 8)
        {
            prefix[1] |= u32::from(index) << 16;
            prefix[4] &= !(1 << 10);
        }
        if frame[0] & 0x0c == 8 && frame[4] & 1 == 0 {
            prefix[4] |= self.packet.protection.fields();
        }
        if let Some(g) = self.packet.width {
            prefix[4] |= if frame[0] == 0x88 && rate >= 12 {
                (1 << 25) | (3 << 20)
            } else {
                u32::from(g.prime()) << 20
            };
        }
        if frame[0] == 0x88 {
            prefix[4] |= 1 << 6;
        } // EE TXD.QOS; host SSN retained.
        if let Some((density, ampdu)) = aggregate {
            prefix[2] |= u32::from(density) << 20;
            if ampdu {
                prefix[2] |= 1 << 12;
                prefix[6] |= MAX_AGG_NUM << 11;
            }
        }
        prefix[5] = u32::from(rate) | (u32::from(short_gi) << 6) | (0x1f << 8) | (15 << 13);
        prefix[7] = frame.len() as u32;
        if let Some(mux) = self.packet.antenna {
            if mux > 1 {
                return Err(Error::Packet);
            }
            prefix[2] |= (u32::from(mux & 1) << 24) | (u32::from((mux >> 1) & 1) << 25);
            prefix[7] |= u32::from((mux >> 2) & 1) << 29;
        }
        prefix[8] = address;
        // Fill through the actual live DMA mapping before it can be named
        // by OWN. Retain its owner before the first descriptor mutation.
        self.io.authority(true, || {
            buffer.write_bytes(0, frame)?;
            buffer.sync();
            Ok(())
        })?;
        self.packet.pending = Some(Pending {
            buffer,
            id,
            queue,
            slot,
            length: frame.len(),
            prefix,
        });
        self.packet.serial = id;
        self.phase = Phase::Failed;
        let ring = &mut self.tx[queue];
        self.io.authority(true, || {
            ring.sync();
            let offset = slot * TX_BYTES;
            if ring.read32(offset)? & OWN != 0 {
                return Err(Error::Descriptor);
            }
            // clear_pci_tx_desc_content preserves DW10's linked-next pointer.
            for (word, value) in prefix.iter().copied().enumerate() {
                ring.write32(offset + word * 4, value)?;
            }
            ring.sync();
            ring.write32(offset, prefix[0] | OWN)?;
            ring.sync();
            Ok(())
        })?;
        self.io.kick(poll)?;
        self.phase = Phase::Running;
        Ok(id)
    }
    fn delivery(&mut self) -> Result<Option<Delivery>, Error> {
        // RTL8723BE: the 8821AE `trx.h` TX entry (buffer dword 10, next
        // dword 12), so the same host receipt.
        if self.rtl8821ae() || self.rtl8723be() {
            return self.ae_delivery();
        }
        if self.rtl8192ee() {
            return self.ee92_delivery();
        }
        let Some(pending) = self.packet.pending.as_ref() else {
            return Ok(None);
        };
        let ring = &self.tx[pending.queue];
        let delivery = self.io.authority(true, || {
            ring.sync();
            let offset = pending.slot * TX_BYTES;
            if ring.read32(offset)? & OWN != 0 {
                return Ok(None);
            }
            // Retry counters and hardware FIFO page fields are not receipt
            // identities. Match the stable buffer/queue/length fields that
            // Linux uses to retire this exact descriptor, not mutable status.
            for word in [0, 1, 7, 8, 9] {
                if ring.read32(offset + word * 4)? != pending.prefix[word] {
                    return Err(Error::Descriptor);
                }
            }
            if ring.read32(offset + 40)?
                != ring.address() as u32 + (((pending.slot + 1) % self.depth) * TX_BYTES) as u32
                || ring.read32(offset + 44)? != 0
            {
                return Err(Error::Descriptor);
            }
            pending.buffer.sync();
            let mut bytes = Vec::new();
            bytes
                .try_reserve_exact(pending.length)
                .map_err(|_| Error::Memory)?;
            bytes.resize(pending.length, 0);
            pending.buffer.read_bytes(0, &mut bytes)?;
            Ok(Some(Delivery {
                id: pending.id,
                bytes,
            }))
        })?;
        if delivery.is_some() {
            let queue = pending.queue;
            self.packet.next[queue] = (pending.slot + 1) % self.depth;
            self.packet.pending = None; // exact vendor terminal DMA receipt.
        }
        Ok(delivery)
    }
    pub(crate) fn poll_delivery(&mut self) -> Result<Option<Delivery>, Error> {
        if self.phase != Phase::Running {
            return Err(Error::State);
        }
        self.phase = Phase::Failed;
        let result = self.delivery()?;
        self.phase = Phase::Running;
        Ok(result)
    }
    /// The complete owner stays retained if this future is dropped at any
    /// actual wait. No re-submission or completion can reopen the phase.
    pub(crate) async fn wait_delivery(&mut self, budget: usize) -> Result<Delivery, Error> {
        if self.phase != Phase::Running || self.packet.pending.is_none() || budget == 0 {
            return Err(Error::State);
        }
        self.phase = Phase::Failed;
        for _ in 0..budget.min(10_000) {
            if let Some(delivery) = self.delivery()? {
                self.phase = Phase::Running;
                return Ok(delivery);
            }
            self.io.delay_us(100).await;
        }
        Err(Error::PacketTimeout)
    }
    pub(crate) fn poll_receive(&mut self) -> Result<Option<Mpdu>, Error> {
        self.poll_receive_step().map(|step| step.packet)
    }
    pub(crate) fn poll_receive_step(&mut self) -> Result<ReceiveStep, Error> {
        if self.rtl8821ae() {
            return self.ae_receive_step();
        }
        if self.rtl8192ee() {
            return self.ee92_receive_step();
        }
        if self.rtl8192ce() {
            return self.ce92_receive_step();
        }
        if self.rtl8723ae() {
            return self.ae8723_receive_step();
        }
        if self.rtl8723be() {
            return self.be8723_receive_step();
        }
        if self.rtl8192de() {
            return self.de92_receive_step();
        }
        if self.phase != Phase::Running {
            return Err(Error::State);
        }
        self.phase = Phase::Failed;
        let slot = self.packet.receive;
        let ring = self.receive.as_mut().ok_or(Error::State)?;
        let buffer = &self.buffers[slot];
        let channel = self.permission.ok_or(Error::State)?.channel();
        let (consumed, packet) = self.io.authority(true, || {
            ring.sync();
            let offset = slot * RX_BYTES;
            let status = ring.read32(offset)?;
            if status & OWN != 0 {
                return Ok((false, None));
            }
            let end = if slot + 1 == self.depth { 1 << 30 } else { 0 };
            if status & (1 << 30) != end
                || ring.read32(offset + 24)? != extent(buffer, RX_BUFFER, 4)?
                || ring.read32(offset + 28)? != 0
            {
                return Err(Error::Descriptor);
            }
            let extra = ring.read32(offset + 4)?;
            let sequence = ring.read32(offset + 8)?;
            let report = ring.read32(offset + 12)?;
            let length = (status & 0x3fff) as usize;
            let start = (((status >> 16) & 15) * 8 + ((status >> 24) & 3)) as usize;
            let ordinary = report & 0xc000 == 0;
            if ordinary && (length < 4 || start.checked_add(length).is_none_or(|n| n > RX_BUFFER)) {
                return Err(Error::Descriptor);
            }
            let mut packet = None;
            let ht = report & (1 << 6) != 0;
            let ht_profile = self.packet.ht
                && ht
                && (12..=19).contains(&(report & 63))
                && report & (1 << 7) == 0
                && (report & (1 << 9) == 0 || self.packet.width.is_some());
            let legacy_profile = !ht && report & (1 << 9) == 0 && report & 63 <= 11;
            // DW1 PAGGR/FAGGR (rtl8188ee trx.h): A-MPDU membership is only
            // admissible on the HT profile, where the station BA owner gates it.
            let aggregated = extra & (3 << 14) != 0;
            if ordinary
                && status & 0xc000 == 0
                && status & 0x3000_0000 == 0x3000_0000
                && extra & (1 << 27) == 0
                && (!aggregated || ht_profile)
                && sequence & 0xf000 == 0
                && (legacy_profile || ht_profile)
                && (24..=if self.packet.ht {
                    26 + 16 + narf_wireless::amsdu::Limit::Ht7935.bytes() + 4
                } else {
                    MAX_MPDU + 4
                })
                    .contains(&length)
            {
                buffer.sync();
                // EE's PHY info is its own28-byte structure inside drvinfo,
                // not rtw88 page1. RXD owns rate/BW; no channel field exists.
                let mut pwdb = None;
                let mut antenna_mux = None;
                let mut short_gi = ht && report & (1 << 8) != 0;
                if status & (1 << 26) != 0 {
                    let info = (((status >> 16) & 15) * 8) as usize;
                    if info < 28 {
                        return Err(Error::Descriptor);
                    }
                    let mut phy = [0; 28];
                    buffer.read_bytes(((status >> 24) & 3) as usize, &mut phy)?;
                    short_gi |= ht && phy[27] & 2 != 0;
                    antenna_mux = Some(
                        ((phy[27] >> 7) & 1) | (((phy[27] >> 6) & 1) << 1) | ((phy[27] & 1) << 2),
                    );
                    // RX_HAL_IS_CCK_RATE(rxmcs): DESC92C_RATE1M..11M.
                    let cck = !ht && report & 63 < 4;
                    // trx.c reads RFPGA0_XA_HSSIPARAMETER2 BIT(9) with RF on.
                    let high = cck && self.io.read32(0x824)? & (1 << 9) != 0;
                    pwdb = Some(super::super::rate_adaptive::rx_pwdb(&phy, cck, high));
                }
                let mut bytes = Vec::new();
                bytes
                    .try_reserve_exact(length - 4)
                    .map_err(|_| Error::Memory)?;
                bytes.resize(length - 4, 0);
                buffer.read_bytes(start, &mut bytes)?;
                let fc = u16::from_le_bytes([bytes[0], bytes[1]]);
                // Open frames may legitimately have SWDEC clear (Linux trx.c).
                // Protected frames must retain their IV/CCMP ciphertext/MIC.
                if bytes.len() == 20 {
                    // BlockAckReq: RCR_ACF stays set (rtl8188ee sw.c receive_config;
                    // mac80211 never toggles FIF_CONTROL in station mode).
                    if fc == 0x84 && !aggregated && status & (1 << 23) == 0 {
                        packet = Some(Mpdu {
                            bytes,
                            channel,
                            ht,
                            short_gi,
                            width40: report & (1 << 9) != 0,
                            aggregated,
                            pwdb,
                            antenna_mux,
                        });
                    }
                } else if bytes.len() >= 24
                    && fc & 0x400 == 0
                    && bytes[22] & 15 == 0
                    && (status & (1 << 23) != 0) == (fc & 0x8c == 0x88)
                    && (fc & 0x4000 == 0 || status & (1 << 27) != 0)
                    && (!aggregated || fc & 0xfc == 0x88)
                {
                    packet = Some(Mpdu {
                        bytes,
                        channel,
                        ht,
                        short_gi,
                        width40: report & (1 << 9) != 0,
                        aggregated,
                        pwdb,
                        antenna_mux,
                    });
                }
            }
            for word in 0..6 {
                ring.write32(offset + word * 4, 0)?;
            }
            buffer.sync();
            ring.sync();
            ring.write32(offset, RX_BUFFER as u32 | end | OWN)?;
            ring.sync();
            Ok((true, packet))
        })?;
        if consumed {
            self.packet.receive = (slot + 1) % self.depth;
        }
        self.phase = Phase::Running;
        Ok(ReceiveStep { consumed, packet })
    }
    /// Terminal stop closes host admission first, attempts all independent
    /// packet/IRQ/PCI gates, and retains every published allocation. A parked
    /// command register is not presented as a DMA-prefetch reclamation proof.
    pub(crate) fn stop_packets(&mut self) -> Result<(), Error> {
        if matches!(
            self.phase,
            Phase::Stopped | Phase::Stopping | Phase::Allocated
        ) {
            return Err(Error::State);
        }
        self.phase = Phase::Stopping;
        self.packet.interrupts = false;
        self.packet.leisure = false;
        self.packet.rate_mask = None;
        self.packet.vht_highest = None;
        let mut result = Ok(());
        // RTL8192CE: 92C IMRs and no HCI DMA-stop byte (0x301 is part of
        // its TX polling doorbell). RTL8192DE: the same 0x120/0x128 IMRs
        // (`rtl8192d/reg.h` `REG_HIMR` / `REG_HIMRE`) with the
        // `REG_PCIE_CTRL_REG + 1` DMA stop `rtl92de_card_disable` uses.
        let ce = self.rtl8192ce() || self.rtl8723ae();
        let (himr, himre) = if self.rtl8723ae() {
            (0x3a8, 0x3ac)
        } else if ce || self.rtl8192de() {
            (0x120, 0x128)
        } else {
            (0xb0, 0xb8)
        };
        for operation in [
            self.io.write32(himr, 0).map_err(Error::from),
            self.io.write32(himre, 0).map_err(Error::from),
            self.io.write8(0x522, 0xff).map_err(Error::from),
            if ce {
                Ok(())
            } else {
                self.io.write8(0x301, 0xff).map_err(Error::from)
            },
        ] {
            if result.is_ok() {
                result = operation;
            }
        }
        let close = (|| {
            let cr = self.io.read8(0x100)?;
            self.io.write8(0x100, cr & !0xcf)?;
            if self.io.read8(0x100)? & 0xcf != 0
                || (!ce && self.io.read8(0x301)? != 0xff)
                || self.io.read32(himr)? != 0
                || self.io.read32(himre)? != 0
            {
                return Err(Error::Readback);
            }
            Ok(())
        })();
        if result.is_ok() {
            result = close;
        }
        let park = self.io.master(false);
        if result.is_ok() {
            result = park;
        }
        self.phase = if result.is_ok() {
            Phase::Stopped
        } else {
            Phase::Failed
        };
        result
    }
}

#[path = "packet_ae.rs"]
pub(crate) mod ae;
#[path = "rtl8723ae/packet_owner.rs"]
pub(crate) mod ae8723;
#[path = "rtl8723be/packet_owner.rs"]
pub(crate) mod be8723;
#[path = "rtl8192ce/packet_owner.rs"]
pub(crate) mod ce92;
#[path = "rtl8192de/packet_owner.rs"]
pub(crate) mod de92;
#[path = "rtl8192ee/packet_owner.rs"]
pub(crate) mod ee92;

#[cfg(any(test, feature = "kernel-test"))]
#[path = "packet_tests.rs"]
pub(crate) mod tests;
