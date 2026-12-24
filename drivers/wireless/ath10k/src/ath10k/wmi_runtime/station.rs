// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/ath/ath10k/. See LICENSES.md.

//! Owned station preparation and legacy association; no key or controlled port.
use super::*;
use crate::ath10k::regulatory::Permission;

#[derive(Debug)]
pub(super) struct Peer {
    /// The station vdev this BSS peer was created on; HTT RX for any other
    /// vdev never reaches this peer's data owner.
    pub(super) vdev: u8,
    pub(super) permission: Permission,
    pub(super) bssid: [u8; 6],
    ids: [u64; 32],
    exchange_stage: u8,
    pub(super) associated: Option<StationAssociated>,
    pub(super) wmm: Option<narf_wireless::wmm::Parameters>,
    pub(super) ht: Option<ht::Profile>,
    /// The association's station RSNE/RSNXE and SAE PMK (boxed: the
    /// composed data tests run near the aarch64 kernel-test stack limit).
    pub(super) rsn: Option<alloc::boxed::Box<pmf::Rsn>>,
    /// Its teardown began; no command of it is sent twice.
    retiring: bool,
}
impl Peer {
    /// A BSS peer created on `vdev` and mapped to HTT peer id `id` through
    /// its own PEER_MAP, for slot-routing tests.
    #[cfg(any(test, feature = "kernel-test"))]
    pub(super) fn mapped_for_test(
        vdev: u8,
        permission: Permission,
        bssid: [u8; 6],
        id: u16,
    ) -> Result<Self, Error> {
        let mut peer = Self {
            vdev,
            permission,
            bssid,
            ids: [0; 32],
            exchange_stage: 0,
            associated: None,
            wmm: None,
            ht: None,
            rsn: None,
            retiring: false,
        };
        let mut map = [3, vdev, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        map[2..4].copy_from_slice(&id.to_le_bytes());
        map[4..10].copy_from_slice(&bssid);
        if !peer.record(&map)? {
            return Err(Error::Malformed);
        }
        Ok(peer)
    }
    pub(super) fn owns(&self, id: u16) -> bool {
        id < 2048 && self.ids[usize::from(id) / 64] & (1u64 << (id % 64)) != 0
    }
    pub(super) fn mapped(&self) -> Option<u16> {
        self.ids
            .iter()
            .enumerate()
            .find_map(|(i, b)| (*b != 0).then(|| (i * 64 + b.trailing_zeros() as usize) as u16))
    }
    pub(super) fn pfc_ids(&self) -> &[u64; 32] {
        &self.ids
    }
    fn record(&mut self, b: &[u8]) -> Result<bool, Error> {
        match b.first() {
            Some(3) => {
                if b.len() != 12 {
                    return Err(Error::Malformed);
                }
                let id = u16::from_le_bytes([b[2], b[3]]);
                if id >= 2048 {
                    return Err(Error::Malformed);
                }
                // htt_rx.c PEER_MAP `vdev_id` (byte 1) must be this peer's vdev.
                if b[1] != self.vdev || b[4..10] != self.bssid {
                    if self.ids[usize::from(id) / 64] & (1u64 << (id % 64)) != 0 {
                        return Err(Error::Malformed);
                    }
                    return Ok(false);
                }
                self.ids[usize::from(id) / 64] |= 1u64 << (id % 64);
                Ok(true)
            }
            Some(4) => {
                if b.len() != 4 {
                    return Err(Error::Malformed);
                }
                let id = u16::from_le_bytes([b[2], b[3]]);
                if id >= 2048 {
                    return Err(Error::Malformed);
                }
                let word = &mut self.ids[usize::from(id) / 64];
                let bit = 1u64 << (id % 64);
                let matched = *word & bit != 0;
                *word &= !bit;
                if matched && self.mapped().is_none() {
                    // A later MAP for this address cannot restore the prior
                    // AP negotiation after its last firmware owner vanished.
                    self.associated = None;
                    self.wmm = None;
                    self.ht = None;
                    self.rsn = None;
                }
                Ok(matched)
            }
            _ => Ok(false),
        }
    }
}

#[path = "station_disconnect.rs"]
mod disconnect;
#[path = "station_pmf.rs"]
pub(super) mod pmf;
pub use disconnect::Disconnected;
impl<T: Hif + HostMemory + HttMemory> Radio<T> {
    pub(in crate::ath10k) fn retained_station_permission(&self) -> Result<Permission, Error> {
        self.station
            .peer
            .as_ref()
            .map(|p| p.permission.clone())
            .ok_or(Error::Failed)
    }
    pub(in crate::ath10k) fn ht_capabilities(&self) -> Option<[u8; 26]> {
        self.htt.wmi.caps.as_ref().and_then(|c| {
            self.chains
                .and_then(|chains| ht::capability(c, false, chains))
        })
    }
    pub(in crate::ath10k) fn ht40_capabilities(&self) -> Option<[u8; 26]> {
        self.htt.wmi.caps.as_ref().and_then(|c| {
            self.chains
                .and_then(|chains| ht::capability(c, true, chains))
        })
    }
    pub(in crate::ath10k) fn vht_capabilities(&self) -> Option<[u8; 12]> {
        self.htt.wmi.caps.as_ref().and_then(|caps| {
            self.chains.and_then(|chains| {
                self.htt
                    .wmi
                    .wide_vht_nss()
                    .and_then(|maximum| ht::vht_wide_capability(caps, chains, maximum))
                    .or_else(|| ht::vht_capability(caps, chains))
            })
        })
    }
    pub(super) async fn send_station_command(
        &mut self,
        command: &[u8],
        validate: &impl Fn() -> Result<(), Error>,
    ) -> Result<(), Error> {
        checked_policy(
            async {
                self.htt
                    .wmi
                    .htc
                    .send_wmi(command)
                    .await
                    .map_err(htt::Error::from)?;
                Ok(())
            },
            validate,
        )
        .await
    }
    pub(in crate::ath10k) fn station_permission(
        &self,
        domain: &narf_wireless::reg::RegulatoryDomain,
        bssid: [u8; 6],
        frequency: u16,
    ) -> Result<Permission, Error> {
        self.station_profile(domain, bssid, frequency).map(|p| p.0)
    }
    fn station_profile(
        &self,
        domain: &narf_wireless::reg::RegulatoryDomain,
        bssid: [u8; 6],
        frequency: u16,
    ) -> Result<(Permission, Option<ht::Profile>), Error> {
        let caps = self.htt.wmi.caps.as_ref().ok_or(Error::Failed)?;
        let own = self.station_own()?;
        let chains = self.chains.ok_or(Error::Failed)?;
        // Only the station client consumes the radar `beacon_found` witness.
        let hint = self.beacon_hints.client_receipt(domain);
        let cached = self
            .scan_cache
            .iter()
            .find(|b| b.bssid == bssid && b.frequency == frequency)
            .ok_or(Error::Unsupported)?;
        let pair = ht40_pair(frequency);
        if let Some(maximum) = self.htt.wmi.wide_vht_nss() {
            if let Ok(Some(profile)) = ht::Profile::offer_wide(caps, cached, own, chains, maximum) {
                if let (Some(partner), Some(wide)) =
                    (profile.secondary, profile.vht.and_then(|v| v.wide))
                {
                    // Contiguous160 needs the whole 160 MHz block (AUTO_BW)
                    // and the radar witness for each constituent; 80+80
                    // needs each separate segment. Either falls back.
                    let permission = if wide.contiguous {
                        Permission::contiguous160_with_hint(
                            caps,
                            domain,
                            frequency,
                            partner,
                            hint.clone(),
                        )
                    } else {
                        Permission::discontiguous_with_hint(
                            caps,
                            domain,
                            frequency,
                            partner,
                            wide.center2,
                            hint.clone(),
                        )
                    };
                    if let Ok(permission) = permission {
                        if permission.center == profile.center
                            && permission.center2 == Some(wide.center2)
                            && permission.contiguous160() == wide.contiguous
                        {
                            return Ok((permission, Some(profile)));
                        }
                    }
                }
            }
        }
        // VHT advertises HT20/40 plus an 80 MHz-capable VHT element, so it is
        // offered only when the whole 80 MHz segment is host-permitted. The
        // occupied receipt then matches the AP's selected 20/40/80 geometry;
        // a VHT offer the AP or policy cannot take falls back to HT40/HT20.
        if let Some(wide) = pair.filter(|_| ht::vht_supported(caps)).and_then(|s| {
            Permission::occupied_width_with_hint(
                caps,
                domain,
                frequency,
                Some(s),
                true,
                hint.clone(),
            )
            .ok()
        }) {
            if let Ok(Some(v)) = ht::Profile::offer(caps, cached, own, ht::Phy::Vht, chains) {
                if let Some(vht) = v.vht {
                    let permission = if vht.eighty {
                        Ok(wide)
                    } else {
                        Permission::occupied_width_with_hint(
                            caps,
                            domain,
                            frequency,
                            v.secondary,
                            false,
                            hint.clone(),
                        )
                    };
                    if let Ok(permission) = permission {
                        if permission.center != v.center
                            || permission.secondary != v.secondary
                            || permission.width80 != vht.eighty
                        {
                            return Err(Error::Unsupported);
                        }
                        return Ok((permission, Some(v)));
                    }
                }
            }
        }
        let ht = ht::Profile::offer(
            caps,
            cached,
            own,
            if pair.is_some() || self.coexistence_wide(bssid, frequency) {
                ht::Phy::Ht40
            } else {
                ht::Phy::Ht20
            },
            chains,
        )?;
        if let Some(h) = ht.filter(|h| {
            h.secondary.is_some()
                && (frequency >= 3000 || self.coexistence_geometry(bssid, frequency, h.secondary))
        }) {
            if let Ok(permission) = Permission::occupied_width_with_hint(
                caps,
                domain,
                frequency,
                h.secondary,
                false,
                hint.clone(),
            ) {
                if permission.center != h.center {
                    return Err(Error::Unsupported);
                }
                return Ok((permission, Some(h)));
            }
        }
        // A denied secondary OR an AP's20-only offer must select a genuine
        // local20 request before publication. Keeping a LocalPhy::ht40 merely
        // because its negotiated offer narrowed to20 would still advertise40
        // without the occupied40 permission whose native owner it promises.
        Ok((
            Permission::occupied_width_with_hint(caps, domain, frequency, None, false, hint)?,
            ht::Profile::offer(caps, cached, own, ht::Phy::Ht20, chains)?,
        ))
    }
    pub fn associated_station(&self) -> Option<StationAssociated> {
        if self.failed {
            return None;
        }
        let peer = self.station.peer.as_ref()?;
        peer.mapped()?;
        peer.associated
    }

    /// Negotiate legacy Open/WPA2-PSK with the shared management plan. This
    /// submits native PEER_ASSOC/VDEV_UP but installs no key and grants no port.
    pub async fn associate_station(
        &mut self,
        domain: &narf_wireless::reg::RegulatoryDomain,
        ssid: &[u8],
        security: narf_wireless::association::SecurityMode,
        sme_ies: &[u8],
    ) -> Result<StationAssociated, Error> {
        self.associate_station_checked(domain, ssid, security, sme_ies, &|| Ok(()))
            .await
    }
    pub(in crate::ath10k) async fn associate_station_checked(
        &mut self,
        domain: &narf_wireless::reg::RegulatoryDomain,
        ssid: &[u8],
        security: narf_wireless::association::SecurityMode,
        sme_ies: &[u8],
        validate: &impl Fn() -> Result<(), Error>,
    ) -> Result<StationAssociated, Error> {
        self.associate_with(domain, ssid, security, None, sme_ies, validate)
            .await
    }
    /// WPA3-Personal: host SAE authentication (shared `JoinPlan` SAE state
    /// machine, as wpa_supplicant `sme_sae_auth` over mac80211) then the
    /// SAE/PMF association. The SAE PMK is retained for the data owner.
    pub(in crate::ath10k) async fn associate_station_sae_checked(
        &mut self,
        domain: &narf_wireless::reg::RegulatoryDomain,
        ssid: &[u8],
        password: &[u8],
        sme_ies: &[u8],
        validate: &impl Fn() -> Result<(), Error>,
    ) -> Result<StationAssociated, Error> {
        if password.is_empty() {
            return Err(Error::Unsupported);
        }
        let security = narf_wireless::association::SecurityMode::Wpa3Sae {
            pwe: narf_wireless::association::SaePwe::Both,
        };
        self.associate_with(domain, ssid, security, Some(password), sme_ies, validate)
            .await
    }
    async fn associate_with(
        &mut self,
        domain: &narf_wireless::reg::RegulatoryDomain,
        ssid: &[u8],
        security: narf_wireless::association::SecurityMode,
        password: Option<&[u8]>,
        sme_ies: &[u8],
        validate: &impl Fn() -> Result<(), Error>,
    ) -> Result<StationAssociated, Error> {
        validate()?;
        if password.is_some() != matches!(security, SecurityMode::Wpa3Sae { .. }) {
            return Err(Error::Unsupported);
        }
        self.htt
            .wmi
            .htc
            .transport
            .check_current()
            .map_err(crate::ath10k::control::Error::from)
            .map_err(htt::Error::from)?;
        use narf_wireless::association::{channel, Bss, JoinPlan, SecurityMode};
        let peer = self.prepared_peer().ok_or(Error::Failed)?;
        if self
            .station
            .peer
            .as_ref()
            .ok_or(Error::Failed)?
            .exchange_stage
            != 0
        {
            return Err(Error::Failed);
        }
        let cached = self
            .scan_cache
            .iter()
            .find(|b| b.bssid == peer.bssid && b.frequency == peer.frequency)
            .ok_or(Error::Failed)?;
        let bss = Bss {
            bssid: cached.bssid,
            ssid: wire::owned(&cached.ssid)?,
            channel: channel::from_frequency(u32::from(cached.frequency))
                .ok_or(Error::Unsupported)?,
            band: None,
            signal_dbm: None, // Native SNR is not an invented RSSI measurement.
            capability: cached.capability,
            beacon_interval: cached.beacon_interval,
            information_elements: wire::owned(&cached.information_elements)?,
        };
        let own = self.station_own()?;
        let offered_wmm = wmm::offer(&bss.information_elements, sme_ies)?;
        let offered_ht = self.station.peer.as_ref().ok_or(Error::Failed)?.ht;
        let vdev = self.station.peer.as_ref().ok_or(Error::Failed)?.vdev;
        let mut plan = JoinPlan::prepare_with_options(
            &bss,
            own,
            ssid,
            security,
            offered_ht.map(|ht| ht.local()),
            pmf::options(security, &bss.information_elements)?,
        )
        .map_err(plan_error)?;
        plan.append_sme_ies(sme_ies).map_err(plan_error)?;
        let mut sae_pmk = None;
        let mut assoc = if let Some(password) = password {
            let (request, pmk) = self
                .authenticate_sae(domain, &mut plan, ssid, password, validate)
                .await?;
            sae_pmk = Some(pmk);
            request
        } else {
            let auth = wire::owned(plan.start_authentication().map_err(plan_error)?)?;
            let response =
                checked_policy(self.exchange_initial_management(domain, &auth), validate).await?;
            // A matching but semantically invalid response is terminal even if
            // the lower transport accepted its address/channel/status envelope.
            self.failed = true;
            wire::owned(
                plan.authentication_response(&response)
                    .map_err(plan_error)?
                    .ok_or(Error::Malformed)?,
            )?
        };
        self.failed = true;
        let rsn = pmf::Rsn::bind(&plan, sae_pmk)?;
        if offered_wmm.is_some() {
            // The generic SME append deliberately forbids caller-supplied
            // WMM. This Information IE belongs to this native queue owner.
            let information = wmm::information();
            if assoc.len().saturating_add(information.len()) > 4096 {
                return Err(Error::Unsupported);
            }
            assoc
                .try_reserve_exact(information.len())
                .map_err(|_| Error::NoMemory)?;
            assoc.extend_from_slice(information);
        }
        self.failed = false;
        let response =
            checked_policy(self.exchange_initial_management(domain, &assoc), validate).await?;
        self.failed = true;
        let aid = plan
            .association_response(&response)
            .map_err(plan_error)?
            .ok_or(Error::Malformed)?;
        let capability = u16::from_le_bytes([response[24], response[25]]);
        let wmm = wmm::response(offered_wmm, &response[30..])?;
        let ht = offered_ht.map(|ht| ht.response(&plan)).transpose()?;
        if ht.is_some() && wmm.is_none() {
            return Err(Error::Unsupported);
        }
        let associated = StationAssociated {
            bssid: peer.bssid,
            frequency: peer.frequency,
            aid,
            protected: security != SecurityMode::Open,
        };
        let mut command = mlme::peer_phy(
            self.wire.dialect,
            vdev,
            associated,
            capability,
            plan.legacy_rates().0,
            wmm.is_some(),
            ht,
        )?;
        // Linux ath10k_peer_assoc_h_crypto: `peer_flags->pmf` for an MFP
        // station on MFP-capable firmware. Only the hardware-key profile
        // sets it; the software profile keeps robust management on the host.
        let pmf_offload = if self.hardware_keys {
            super::hw_keys::management_offload(self.wire.dialect, self.features, plan.pmf())
        } else {
            None
        };
        if let Some(flag) = pmf_offload {
            super::hw_keys::mark_peer_pmf(self.wire.dialect, &mut command, flag)?;
        }
        self.station.peer_pmf_offload = pmf_offload.is_some();
        let up = mlme::up(self.wire.dialect, vdev, peer.bssid, aid)?;
        let contention = wmm
            .or_else(|| {
                self.ap_dirty_wmm
                    .then(|| wmm::legacy_defaults(peer.frequency, plan.legacy_rates().0))
            })
            .map(|p| wmm::command(self.wire.dialect, p))
            .transpose()?;
        // `ieee80211_set_wmm_default` when the next BSS has no WMM.
        self.ap_dirty_wmm |= wmm.is_some();
        // Existing failed state precedes both publications and stays retained
        // if any command's waiter is dropped. CE receipt is no firmware ACK.
        for command in contention.iter().chain([&command, &up]) {
            self.send_station_command(command, validate).await?;
        }
        self.ap_dirty_wmm = wmm.is_some();
        // Consume maps/unmaps/completions already received with the command
        // receipts before reporting the configured peer; never revive a lost
        // peer. Flood/cancellation keeps this same owner closed.
        let deadline = crate::ath10k::platform::time::Deadline::after_ms(3000);
        for _ in 0..4096 {
            crate::ath10k::platform::yield_now().await;
            if deadline.expired() {
                return Err(Error::Timeout);
            }
            let event = checked_policy(self.station_progress(), validate).await?;
            if self.station.peer.as_ref().and_then(Peer::mapped).is_none() {
                return Err(Error::Failed);
            }
            match event {
                htt::Event::Idle => {
                    self.station.peer.as_mut().ok_or(Error::Failed)?.associated = Some(associated);
                    self.station.peer.as_mut().ok_or(Error::Failed)?.wmm = wmm;
                    self.station.peer.as_mut().ok_or(Error::Failed)?.ht = ht;
                    self.station.peer.as_mut().ok_or(Error::Failed)?.rsn = rsn;
                    self.failed = false;
                    return Ok(associated);
                }
                htt::Event::Progress => {}
                other => self.queue(other)?,
            }
        }
        Err(Error::Timeout)
    }

    pub fn prepared_peer(&self) -> Option<PeerPrepared> {
        if self.failed {
            return None;
        }
        self.prepared_peer_snapshot()
    }
    pub(super) fn prepared_peer_snapshot(&self) -> Option<PeerPrepared> {
        let peer = self.station.peer.as_ref()?;
        Some(PeerPrepared {
            bssid: peer.bssid,
            frequency: peer.permission.frequency,
            center_frequency: chandef(&peer.permission).0,
            second_center_frequency: chandef(&peer.permission).1,
            bandwidth_mhz: bandwidth(&peer.permission),
            peer_id: peer.mapped()?,
            maximum_power_dbm: peer.permission.half_dbm / 2,
        })
    }
    /// The native bridge supplies only the installed authenticated host
    /// policy. Select the exact BSS captured by a completed passive scan.
    pub async fn prepare_station(
        &mut self,
        domain: &narf_wireless::reg::RegulatoryDomain,
        bssid: [u8; 6],
        frequency: u16,
    ) -> Result<PeerPrepared, Error> {
        self.prepare_station_checked(domain, bssid, frequency, &|| Ok(()))
            .await
    }
    pub(in crate::ath10k) async fn prepare_station_checked(
        &mut self,
        domain: &narf_wireless::reg::RegulatoryDomain,
        bssid: [u8; 6],
        frequency: u16,
        validate: &impl Fn() -> Result<(), Error>,
    ) -> Result<PeerPrepared, Error> {
        validate()?;
        if self.failed
            || self.ready.is_none()
            || self.station.peer.is_some()
            || self.scan_pending.is_some()
        {
            return Err(Error::Failed);
        }
        // One channel across station slots (`ath10k_tlv_if_limit`).
        if !self.sibling_channel_admits(frequency) {
            return Err(Error::Unsupported);
        }
        self.prepare_coexistence(domain, bssid, frequency, validate)
            .await?;
        let bss = self
            .scan_cache
            .iter()
            .find(|b| b.bssid == bssid && b.frequency == frequency)
            .ok_or(Error::Unsupported)?;
        let mut dtim = 1;
        let mut seen = false;
        let mut ies = bss.information_elements.as_slice();
        while !ies.is_empty() {
            let h = ies.get(..2).ok_or(Error::Malformed)?;
            let n = usize::from(h[1]);
            let body = ies.get(2..2 + n).ok_or(Error::Malformed)?;
            if h[0] == 5 {
                if seen || body.len() < 4 || body[1] == 0 || body[0] >= body[1] {
                    return Err(Error::Malformed);
                }
                seen = true;
                dtim = body[1];
            }
            ies = &ies[2 + n..];
        }
        let beacon_interval = bss.beacon_interval;
        let (permission, ht) = self.station_profile(domain, bssid, frequency)?;
        self.bind_coexistence_width(bssid, &permission)?;
        let rd = self.wire.domain(&permission)?;
        let power = self.wire.power(&permission)?;
        // A station BSS lives on its slot's vdev: the managed vdev for the home
        // station, the P2P_CLI vdev for a P2P client (`arvif->vdev_id`).
        let vdev = self.station_vdev();
        let mut start = self
            .wire
            .start_station(vdev, &permission, beacon_interval, dtim)?;
        if let Some(ht) = ht {
            let channel = if self.wire.dialect == Dialect::Tlv {
                84
            } else {
                4
            };
            wire::put(
                &mut start,
                channel + 12,
                ht.start_mode(frequency) | ht.channel_flags() | wire::start_center2(&permission).1,
            );
        }
        let inventory = if permission.secondary.is_some() {
            Some(
                self.wire
                    .station_ht40_channels(&permission, ht.is_some_and(|h| h.vht.is_some()))?,
            )
        } else if self.channels_stale && !self.sibling_has_peer() {
            Some(self.wire.channels(&self.channels)?)
        } else {
            None
        };
        let own_channels = permission.secondary.is_some();
        let stale_after = own_channels || self.channels_stale && inventory.is_none();
        let create = self.wire.peer(vdev, bssid)?;
        self.station.peer = Some(Peer {
            vdev,
            permission: permission.clone(),
            bssid,
            ids: [0; 32],
            exchange_stage: 0,
            associated: None,
            wmm: None,
            ht,
            rsn: None,
            retiring: false,
        });

        self.channels_stale |= own_channels;
        // Even an unsent/ambiguous START cannot be retried under this owner.
        // The nested native mission transport retains all published DMA.
        self.failed = true;
        for command in [&rd, &power]
            .into_iter()
            .chain(inventory.iter())
            .chain([&start])
        {
            self.send_station_command(command, validate).await?;
        }
        self.channels_stale = stale_after;
        let deadline = crate::ath10k::platform::time::Deadline::after_ms(5_000);
        let mut started = false;
        for _ in 0..65_536 {
            // Continuous ready events must not monopolize the retained owner.
            crate::ath10k::platform::yield_now().await;
            if deadline.expired() {
                return Err(Error::Timeout);
            }
            let event = checked_policy(async { Ok(self.htt.poll().await?) }, validate).await?;
            match event {
                htt::Event::Wmi(bytes)
                    if wire::word(&bytes, 0)? & 0xffffff == self.wire.start_response_id() =>
                {
                    if self.wire.start_response(vdev, &bytes[4..])?.is_some() {
                        started = true;
                        break;
                    }
                }
                htt::Event::Idle => crate::ath10k::platform::yield_now().await,
                htt::Event::Progress => {}
                // The radio observers and a sibling slot's PEER_MAP/UNMAP see
                // the event once here (`station_event` parks the sibling's),
                // instead of reaching a later data step that skips them.
                other => match self.station_event(other)? {
                    htt::Event::Idle | htt::Event::Progress => {}
                    other => self.queue(other)?,
                },
            }
        }
        if !started {
            return Err(Error::Timeout);
        }
        self.send_station_command(&create, validate).await?;
        let deadline = crate::ath10k::platform::time::Deadline::after_ms(5_000);
        for _ in 0..65_536 {
            // Continuous ready events must not monopolize the retained owner.
            crate::ath10k::platform::yield_now().await;
            if deadline.expired() {
                return Err(Error::Timeout);
            }
            let event = checked_policy(self.station_progress(), validate).await?;
            match event {
                htt::Event::Idle => {
                    if let Some(id) = self.station.peer.as_ref().and_then(Peer::mapped) {
                        self.failed = false;
                        return Ok(PeerPrepared {
                            bssid,
                            frequency,
                            center_frequency: chandef(&permission).0,
                            second_center_frequency: chandef(&permission).1,
                            bandwidth_mhz: bandwidth(&permission),
                            peer_id: id,
                            maximum_power_dbm: permission.half_dbm / 2,
                        });
                    }
                    crate::ath10k::platform::yield_now().await;
                }
                htt::Event::Progress => {}
                other => self.queue(other)?,
            }
        }
        Err(Error::Timeout)
    }
    /// Initial MLME frames are bound to the prepared BSS and current host
    /// policy. No data/PMF/offchannel frame is accepted by this transport stage.
    pub async fn transmit_management(
        &mut self,
        domain: &narf_wireless::reg::RegulatoryDomain,
        frame: &[u8],
    ) -> Result<ManagementReceipt, Error> {
        if self.failed || self.prepared_peer().is_none() {
            return Err(Error::Failed);
        }
        let peer = self.station.peer.as_ref().ok_or(Error::Failed)?;
        let permission = peer.permission.clone();
        permission.check(domain)?;
        management::validate(frame, self.station_own()?, peer.bssid)?;
        if frame[0] == 0 {
            let bss = self
                .scan_cache
                .iter()
                .find(|b| b.bssid == peer.bssid && b.frequency == permission.frequency)
                .ok_or(Error::Failed)?;
            let mut ies = &frame[28..];
            while !ies.is_empty() {
                let n = usize::from(ies[1]);
                if ies[0] == 0 && ies[2..2 + n] != bss.ssid {
                    return Err(Error::Unsupported);
                }
                ies = &ies[2 + n..];
            }
        }
        self.failed = true;
        let receipt = self.send_management_frame(frame).await?;
        self.failed = false;
        Ok(receipt)
    }
    /// Publish one already-validated management frame on the native path.
    /// The caller owns the failed/closed state around this await.
    pub(super) async fn send_management_frame(
        &mut self,
        frame: &[u8],
    ) -> Result<ManagementReceipt, Error> {
        let path = management::path(
            self.wire.dialect,
            self.features,
            self.htt.wmi.caps.as_ref().ok_or(Error::Failed)?,
        )?;
        let receipt = match path {
            management::Path::Htt => {
                let id = self
                    .htt
                    .transmit(
                        htt::tx::Parameters {
                            kind: htt::tx::Kind::Management,
                            vdev: self.station_vdev(),
                            tid: 17,
                            hardware_crypto: false,
                        },
                        frame,
                    )
                    .await?;
                ManagementReceipt {
                    token: ManagementToken::Htt(id),
                    terminal_expected: true,
                }
            }
            management::Path::Inline(command) => {
                let command = management::inline(command, self.station_vdev(), frame)?;
                self.htt
                    .wmi
                    .htc
                    .send_wmi(&command)
                    .await
                    .map_err(htt::Error::from)?;
                ManagementReceipt {
                    token: ManagementToken::Inline,
                    terminal_expected: false,
                }
            }
            management::Path::Reference => {
                let (id, address) = self.htt.wmi.htc.transport.prepare_wmi_management(frame)?;
                let command = management::reference(self.station_vdev(), id, address, frame)?;
                self.htt
                    .wmi
                    .htc
                    .send_wmi(&command)
                    .await
                    .map_err(htt::Error::from)?;
                ManagementReceipt {
                    token: ManagementToken::Wmi(id),
                    terminal_expected: true,
                }
            }
        };
        Ok(receipt)
    }
    /// Own the first Open-System Authentication and Association responses.
    /// This advances no WMI association/key state and grants no data port.
    /// Each exchange is one-shot: cancellation or malformed/error completion
    /// closes this radio until an owned reset reconstructs it.
    pub async fn exchange_initial_management(
        &mut self,
        domain: &narf_wireless::reg::RegulatoryDomain,
        frame: &[u8],
    ) -> Result<Vec<u8>, Error> {
        self.exchange_management(domain, Some(frame), false).await
    }
    /// `frame: None` keeps waiting for the next response without sending
    /// (an SAE frame the plan silently discarded). `sae` admits algorithm-3
    /// Authentication responses of any status for the shared plan to judge,
    /// and keeps the stage at authentication until the plan completes.
    pub(super) async fn exchange_management(
        &mut self,
        domain: &narf_wireless::reg::RegulatoryDomain,
        frame: Option<&[u8]>,
        sae: bool,
    ) -> Result<Vec<u8>, Error> {
        if self.failed || self.prepared_peer().is_none() {
            return Err(Error::Failed);
        }
        let peer = self.station.peer.as_ref().ok_or(Error::Failed)?;
        let expected = match (
            peer.exchange_stage,
            frame.map_or(Some(0xb0), |f| f.first().copied()),
        ) {
            (0, Some(0xb0)) => 0xb0,
            (1, Some(0)) if !sae => 0x10,
            _ => return Err(Error::Unsupported),
        };
        if frame.is_none() && !sae || sae && frame.is_some_and(|f| f.get(24..26) != Some(&[3, 0])) {
            return Err(Error::Unsupported);
        }
        let bssid = peer.bssid;
        let frequency = peer.permission.frequency;
        let own = self.station_own()?;
        if let Some(frame) = frame {
            self.transmit_management(domain, frame).await?;
        }
        self.failed = true;
        let deadline = crate::ath10k::platform::time::Deadline::after_ms(3000);
        for _ in 0..65_536 {
            // Native CE/HTC polling may stay immediately ready under a
            // management RX flood. Every iteration must yield with this
            // same failed/retained owner, including discarded responses.
            crate::ath10k::platform::yield_now().await;
            if deadline.expired() {
                return Err(Error::Timeout);
            }
            let event = self.station_progress().await?;
            if self.station.peer.as_ref().and_then(Peer::mapped).is_none() {
                return Err(Error::Failed);
            }
            match event {
                htt::Event::Wmi(bytes)
                    if wire::word(&bytes, 0)? & 0xffffff == self.wire.management_event =>
                {
                    let rx = self.wire.management(&bytes[4..], self.features)?;
                    let f = &rx.frame;
                    if rx.status & !0x40 != 0
                        || wire::channel_to_frequency(rx.channel) != Some(frequency)
                        || f.len() < 30
                        || f[0] != expected
                        || u16::from_le_bytes([f[0], f[1]]) & 0xc700 != 0
                        || f[22] & 15 != 0
                        || f[4..10] != own
                        || f[10..16] != bssid
                        || f[16..22] != bssid
                    {
                        continue;
                    }
                    if sae {
                        // SAE Commit/Confirm (anti-clogging and H2E use
                        // nonzero status): the shared plan judges the body.
                        if f[24..26] != [3, 0] || !matches!(f[26], 1 | 2) || f[27] != 0 {
                            continue;
                        }
                        self.failed = false;
                        return Ok(rx.frame);
                    }
                    let status = if expected == 0xb0 {
                        if f[24..28] != [0, 0, 2, 0] {
                            continue;
                        }
                        u16::from_le_bytes([f[28], f[29]])
                    } else {
                        u16::from_le_bytes([f[26], f[27]])
                    };
                    if status != 0 {
                        return Err(Error::Firmware(u32::from(status)));
                    }
                    self.station
                        .peer
                        .as_mut()
                        .ok_or(Error::Failed)?
                        .exchange_stage += 1;
                    self.failed = false;
                    return Ok(rx.frame);
                }
                htt::Event::Idle => {}
                htt::Event::Progress => {}
                other => self.queue(other)?,
            }
        }
        Err(Error::Timeout)
    }
    pub fn take_management_completion(&mut self) -> Option<ManagementCompletion> {
        self.management_done.pop_front()
    }
    /// The current slot's next event: one a sibling slot parked for it
    /// (its own PEER_MAP, RX, BA note or BSS management polled while the
    /// sibling owned the radio), else a fresh poll. Every station wait loop
    /// (prepare START/PEER_MAP, association, MLME, protection/flush,
    /// disconnect, WoW) therefore sees its own parked events.
    pub(super) async fn station_progress(&mut self) -> Result<htt::Event, Error> {
        if let Some(event) = self.station.inbox.pop_front() {
            return self.slot_event(event);
        }
        let event = self.htt.poll().await?;
        // Without a live data owner nobody else answers 10.4 firmware asking
        // for frames (`ath10k_htt_rx_tx_fetch_ind` answers at once).
        if self.station.data.as_ref().is_none_or(data::State::lost) {
            self.htt.refuse_pfc_fetches()?;
        }
        self.station_event(event)
    }
    pub(super) fn station_event(&mut self, event: htt::Event) -> Result<htt::Event, Error> {
        // A GO beside this slot consumes the events it owns.
        if self.ap_is_go() {
            let frame = self.management_frame(&event);
            let primary = self.primary.id();
            if !self.station.claims(&event, primary, frame.as_deref()) {
                match self.route_go(event, frame.as_deref()) {
                    Some(event) => return self.station_event_owned(event),
                    None => return Ok(htt::Event::Progress),
                }
            }
        }
        self.station_event_owned(event)
    }
    fn station_event_owned(&mut self, event: htt::Event) -> Result<htt::Event, Error> {
        self.observe_beacon_hint_event(&event)?;
        self.observe_dwell_scan(&event)?;
        self.observe_roc(&event)?;
        self.capture_roc_management(&event)?;
        self.observe_coexistence(&event)?;
        if let htt::Event::Wmi(bytes) = &event {
            if self.wire.dialect == Dialect::Tlv {
                if let Some(reports) = management::completions(bytes)? {
                    let mut ids = Vec::new();
                    ids.try_reserve_exact(reports.len())
                        .map_err(|_| Error::NoMemory)?;
                    ids.extend(reports.iter().map(|r| r.id));
                    // The GO's own descriptors complete on its session.
                    let reports = self.route_go_management(reports);
                    if self.management_done.len() + reports.len() > 128 {
                        return Err(Error::Exhausted);
                    }
                    self.management_done
                        .try_reserve(reports.len())
                        .map_err(|_| Error::NoMemory)?;
                    self.htt.wmi.htc.transport.complete_wmi_management(&ids)?;
                    self.management_done.extend(reports);
                    return Ok(htt::Event::Progress);
                }
            }
        }
        if let htt::Event::Message(bytes) = &event {
            if self.observe_roc_peer(bytes)? {
                return Ok(htt::Event::Progress);
            }
            if let Some(peer) = &mut self.station.peer {
                if peer.record(bytes)? {
                    return Ok(htt::Event::Progress);
                }
            }
            // htt_rx.c ath10k_peer_map_event keys the peer by its vdev: a
            // map/unmap this slot did not record may be the sibling's.
            if matches!(bytes.first(), Some(3 | 4)) {
                if let Some(sibling) = self.p2p_client.as_deref_mut().filter(|s| s.peer.is_some()) {
                    sibling.park(htt::Event::Message(bytes.clone()));
                }
            }
        }
        Ok(event)
    }
    /// An event a sibling slot parked for this one: only this slot's own
    /// peer map/unmap bookkeeping runs again (radio-level observers already
    /// saw the event when it was first polled).
    pub(super) fn slot_event(&mut self, event: htt::Event) -> Result<htt::Event, Error> {
        if let htt::Event::Message(bytes) = &event {
            if let Some(peer) = &mut self.station.peer {
                if peer.record(bytes)? {
                    return Ok(htt::Event::Progress);
                }
            }
        }
        Ok(event)
    }
    /// The future station worker must drive this same retained event path.
    /// No peer-map event authenticates an association or opens a data port.
    pub async fn poll_station(&mut self) -> Result<htt::Event, Error> {
        if self.failed || self.station.peer.is_none() {
            return Err(Error::Failed);
        }
        self.failed = true;
        let event = self.station_progress().await?;
        self.failed = false;
        Ok(event)
    }
}

/// The HT40 partner inside the qualified 80 MHz segments.
fn ht40_pair(frequency: u16) -> Option<u16> {
    Some(match frequency {
        5180 | 5220 | 5745 | 5785 => frequency + 20,
        5200 | 5240 | 5765 | 5805 => frequency - 20,
        // Radar HT40 pairs ch52/56 .. ch140/144 (lower channel at a 40 MHz
        // boundary from ch36), admitted only under a client radar witness.
        f if Permission::dfs_frequency(f) => {
            if (f - 5180) % 40 == 0 {
                f + 20
            } else {
                f - 20
            }
        }
        _ => return None,
    })
}
/// cfg80211 chandef `center_freq1`/`center_freq2`: a contiguous160
/// receipt reports its whole 160 MHz center and no second segment.
fn chandef(permission: &Permission) -> (u16, Option<u16>) {
    match permission.center2 {
        Some(second) if permission.contiguous160() => ((permission.center + second) / 2, None),
        second => (permission.center, second),
    }
}
fn bandwidth(permission: &Permission) -> u8 {
    if permission.center2.is_some() {
        160
    } else if permission.width80 {
        80
    } else if permission.secondary.is_some() {
        40
    } else {
        20
    }
}
pub(super) fn plan_error(error: narf_wireless::association::Error) -> Error {
    use narf_wireless::association::Error as PlanError;
    match error {
        PlanError::Rejected(status) => Error::Firmware(u32::from(status)),
        PlanError::UnsupportedRates | PlanError::UnsupportedSecurity => Error::Unsupported,
        PlanError::InvalidBss | PlanError::Protocol => Error::Malformed,
        PlanError::Busy => Error::Failed,
    }
}
