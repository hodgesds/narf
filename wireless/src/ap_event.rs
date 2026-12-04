// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Typed AP receive delivery to the exact requesting socket. The retained
//! grant supplements actual native copy/RF/peer proof; it supplies none.
use super::*;
use alloc::{vec, vec::Vec};

#[derive(Clone, Debug)]
pub struct ApEventAuthority {
    pub(super) guard: ApControlAuthority,
}
impl ApControlAuthority {
    /// Retain actual notification authority after a completed registration
    /// without holding its native-control serialization lease indefinitely.
    /// This creates no grant and cannot retarget a closed/rebound socket.
    pub fn event_authority(&self) -> Result<ApEventAuthority, WirelessError> {
        // REGISTER_FRAME is allowed before administrative UP. Capturing
        // the actual grant/identity opens no RX; publication requires UP.
        self.current()?;
        let mut guard = self.clone();
        guard.reservation = None;
        guard.reserved = false;
        let event = ApEventAuthority { guard };
        event.guard.current()?;
        Ok(event)
    }
}
impl ApEventAuthority {
    /// Registration liveness before administrative UP. This does not permit
    /// frame delivery; every typed receive method still requires UP.
    pub fn registration_current(&self) -> Result<(), WirelessError> {
        self.guard.current()
    }
    pub fn current(&self) -> Result<(), WirelessError> {
        self.guard.require_up()
    }
    pub fn check_for<I: WirelessNetIface + ?Sized>(&self, iface: &I) -> Result<(), WirelessError> {
        self.guard.check_for(iface)?;
        self.current()
    }
    /// The concrete driver must just have rechecked the native copy epoch,
    /// channel/RF owner and installed filter. This method grants no frame.
    pub fn management_received(
        &self,
        frequency_mhz: u32,
        signal_dbm: Option<i8>,
        frame: &[u8],
    ) -> Result<(), WirelessError> {
        self.deliver(59, self.management_attrs(frequency_mhz, signal_dbm, frame)?)
    }
    fn management_attrs(
        &self,
        frequency_mhz: u32,
        signal_dbm: Option<i8>,
        frame: &[u8],
    ) -> Result<Vec<u8>, WirelessError> {
        if !(24..=4096).contains(&frame.len()) || frame[0] & 15 != 0 || frequency_mhz == 0 {
            return Err(WirelessError::InvalidArgs);
        }
        let mut attrs = self.base()?;
        attr(&mut attrs, 38, &frequency_mhz.to_ne_bytes());
        if let Some(signal) = signal_dbm {
            attr(&mut attrs, 151, &i32::from(signal).to_ne_bytes());
        }
        attr(&mut attrs, 51, frame);
        Ok(attrs)
    }
    /// The native owner independently proves the peer/cipher/replay facts.
    /// Ordinary Ethernet/IP rings never authorize this EAPOL delivery.
    pub fn control_received(
        &self,
        peer: [u8; 6],
        ethertype: u16,
        pdu: &[u8],
        unencrypted: bool,
    ) -> Result<(), WirelessError> {
        self.deliver(129, self.control_attrs(peer, ethertype, pdu, unencrypted)?)
    }
    fn control_attrs(
        &self,
        peer: [u8; 6],
        ethertype: u16,
        pdu: &[u8],
        unencrypted: bool,
    ) -> Result<Vec<u8>, WirelessError> {
        if peer == [0; 6]
            || peer[0] & 1 != 0
            || !matches!(ethertype, 0x888e | 0x88c7)
            || pdu.is_empty()
            || pdu.len() > 2304
        {
            return Err(WirelessError::InvalidArgs);
        }
        let mut attrs = self.base()?;
        attr(&mut attrs, 6, &peer);
        attr(&mut attrs, 102, &ethertype.to_ne_bytes());
        if unencrypted {
            attr(&mut attrs, 103, &[]);
        }
        attr(&mut attrs, 51, pdu);
        Ok(attrs)
    }
    /// Complete arbitrary source/interface callbacks and serialize this exact
    /// native management event outside driver State. After preparation, the
    /// driver must recheck its original source/RF/native receive proof before
    /// the callback-free fixed-source checks in `PreparedApEvent::deliver`.
    pub fn prepare_management_received(
        &self,
        frequency_mhz: u32,
        signal_dbm: Option<i8>,
        frame: &[u8],
    ) -> Result<PreparedApEvent, WirelessError> {
        self.prepare(59, self.management_attrs(frequency_mhz, signal_dbm, frame)?)
    }
    /// Prepare only typed SME control delivery. Ordinary preauthentication
    /// additionally requires the driver's current DATA authorization proof
    /// after every callback here; preparation supplies no such admission.
    pub fn prepare_control_received(
        &self,
        peer: [u8; 6],
        ethertype: u16,
        pdu: &[u8],
        unencrypted: bool,
    ) -> Result<PreparedApEvent, WirelessError> {
        self.prepare(129, self.control_attrs(peer, ethertype, pdu, unencrypted)?)
    }
    /// Serialize an actual firmware-SME association indication. The generation
    /// is an observed wire counter, never native peer/key/port authority. After
    /// preparation, the driver must prove its original source, receive epoch
    /// and exact AP/peer owner before consuming this token.
    pub fn prepare_station_associated(
        &self,
        peer: [u8; 6],
        generation: u32,
        assoc_req_ies: &[u8],
    ) -> Result<PreparedApEvent, WirelessError> {
        if assoc_req_ies.is_empty() || assoc_req_ies.len() > 2304 {
            return Err(WirelessError::InvalidArgs);
        }
        let mut rest = assoc_req_ies;
        while !rest.is_empty() {
            let length = usize::from(*rest.get(1).ok_or(WirelessError::InvalidArgs)?);
            rest = rest.get(2 + length..).ok_or(WirelessError::InvalidArgs)?;
        }
        let mut attrs = self.station_attrs(peer, generation)?;
        attr(&mut attrs, 42, assoc_req_ies);
        self.prepare(19, attrs)
    }
    /// Serialize native peer loss after the driver has applied its denial.
    /// No association IEs, authorization, key state or invented reason follows
    /// from this notification. Genuine loss delivery needs no DATA port.
    pub fn prepare_station_lost(
        &self,
        peer: [u8; 6],
        generation: u32,
    ) -> Result<PreparedApEvent, WirelessError> {
        self.prepare(20, self.station_attrs(peer, generation)?)
    }
    fn station_attrs(&self, peer: [u8; 6], generation: u32) -> Result<Vec<u8>, WirelessError> {
        if peer == [0; 6] || peer[0] & 1 != 0 {
            return Err(WirelessError::InvalidArgs);
        }
        // nl80211_send_station: actual IFINDEX/WDEV, MAC and generation,
        // empty nested STA_INFO when no measured station fields are supplied.
        let mut attrs = self.identity_attrs(false)?;
        attr(&mut attrs, 6, &peer);
        attr(&mut attrs, 46, &generation.to_ne_bytes());
        attr(&mut attrs, 21 | (1 << 15), &[]);
        Ok(attrs)
    }
    fn prepare(&self, command: u8, attrs: Vec<u8>) -> Result<PreparedApEvent, WirelessError> {
        let iface = self.guard.iface.upgrade().ok_or(WirelessError::Denied)?;
        let original = self.native_emission_for(iface.as_ref())?;
        self.current()?;
        let message = message(command, &attrs);
        self.current()?;
        Ok(PreparedApEvent {
            source: self.clone(),
            original,
            message,
        })
    }
    fn base(&self) -> Result<Vec<u8>, WirelessError> {
        self.identity_attrs(true)
    }
    fn identity_attrs(&self, include_wiphy: bool) -> Result<Vec<u8>, WirelessError> {
        self.current()?;
        let iface = self.guard.iface.upgrade().ok_or(WirelessError::Denied)?;
        let wiphy = crate::registry::wiphy_index(iface.wiphy_id()).ok_or(WirelessError::Denied)?;
        let mut attrs = Vec::new();
        if include_wiphy {
            attr(&mut attrs, 1, &wiphy.to_ne_bytes());
        }
        let ifindex = self.guard.netdev_ifindex()?;
        attr(&mut attrs, 3, &ifindex.to_ne_bytes());
        let wdev = self.guard.target.wdev(wiphy);
        attr(&mut attrs, 153, &wdev.to_ne_bytes());
        Ok(attrs)
    }
    fn deliver(&self, command: u8, attrs: Vec<u8>) -> Result<(), WirelessError> {
        self.current()?;
        let message = message(command, &attrs);
        self.current()?;
        self.guard
            .reply
            .deliver(message)
            .map_err(|_| WirelessError::Denied)
    }
}
/// Serialized for the original AP event source/receiver only. Its final
/// delivery re-validates the guard's live authority (live role and
/// generation, reservation, target, registry, admin grant) before the
/// fixed message is emitted, without invoking the reply sink's `current()`
/// callback; source liveness is covered by the retained emission
/// authority. It grants no native receive/key/RF/DATA authority: the
/// concrete driver must recheck those original proofs immediately before
/// consuming this token.
pub struct PreparedApEvent {
    source: ApEventAuthority,
    original: ApEmissionAuthority,
    message: Vec<u8>,
}
impl fmt::Debug for PreparedApEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PreparedApEvent")
            .field("message_len", &self.message.len())
            .finish_non_exhaustive()
    }
}
impl PreparedApEvent {
    pub fn deliver(self) -> Result<(), WirelessError> {
        // `matches_control` compares the emission authority's captured
        // mode/generation against the guard's snapshots from the same bind,
        // so it cannot see a live mode/generation ABA bump after
        // preparation. Re-validate the guard's live authority as well —
        // but without `guard.current()`: `check()` calls the reply sink's
        // `current()` callback, and final delivery must perform no dynamic
        // source callback (#2255). `check_without_reply` re-reads the live
        // role and generation and re-checks the reservation lease, target,
        // registry entry and admin grant; source liveness is already
        // covered by `matches_control` → `ApEmissionAuthority::current()`.
        if !matches!(self.source.guard.kind, ControlKind::Ap)
            || !matches!(self.source.guard.mode, 3 | 9)
            || !self.original.matches_control(&self.source.guard)
            || self.source.guard.check_without_reply(None).is_err()
        {
            return Err(WirelessError::Denied);
        }
        self.source
            .guard
            .reply
            .deliver(self.message)
            .map_err(|_| WirelessError::Denied)
    }
}
fn message(command: u8, attrs: &[u8]) -> Vec<u8> {
    // nl80211's in-tree family has the stable generic-netlink version1.
    // Notification sequence/sender are zero, as cfg80211 RX events are.
    let mut message = vec![0; 16];
    message[4..6].copy_from_slice(&crate::nl80211::NL80211_FAMILY_ID.to_ne_bytes());
    message.extend_from_slice(&[command, 1, 0, 0]);
    message.extend_from_slice(attrs);
    let len = message.len() as u32;
    message[..4].copy_from_slice(&len.to_ne_bytes());
    message
}
fn attr(out: &mut Vec<u8>, kind: u16, payload: &[u8]) {
    out.extend_from_slice(&((payload.len() + 4) as u16).to_ne_bytes());
    out.extend_from_slice(&kind.to_ne_bytes());
    out.extend_from_slice(payload);
    out.resize((out.len() + 3) & !3, 0);
}
