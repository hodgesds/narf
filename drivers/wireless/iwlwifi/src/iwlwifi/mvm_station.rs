// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.

//! Composed legacy station lifecycle for the native API77 interface.
use super::{Owner, Phase};
use crate::future_heap;
#[cfg(feature = "module")]
use crate::iwlwifi::module::kernel::*;
use alloc::{sync::Arc, vec::Vec};
use core::sync::atomic::AtomicBool;
use narf_wireless::{
    association::{Bss, SecurityMode},
    reg::RegulatoryDomain,
};
use zeroize::Zeroizing;

/// Station credential of one native join.
pub(in crate::iwlwifi) enum Credential {
    Open,
    /// WPA2-PSK PMK for the native four-way owner.
    Psk(Zeroizing<[u8; 32]>),
    /// WPA3-Personal password for host SAE (sae_pwe 2) plus PMF.
    Sae(Zeroizing<Vec<u8>>),
    /// An external supplicant: its elements (RSNE first) are the join's
    /// `elements`; keys and the port come from `add_key`/SET_STATION.
    External(alloc::boxed::Box<narf_wireless::ExternalSecurity>),
}
impl Credential {
    pub(in crate::iwlwifi) fn mode(&self) -> SecurityMode {
        match self {
            Credential::Open => SecurityMode::Open,
            Credential::Psk(_) => SecurityMode::Wpa2Psk,
            Credential::Sae(_) => SecurityMode::Wpa3Sae {
                pwe: narf_wireless::association::SaePwe::Both,
            },
            Credential::External(security) => SecurityMode::External {
                mfp: security.use_mfp,
                privacy: security.privacy,
            },
        }
    }
}

impl Owner {
    #[cfg(any(test, feature = "kernel-test"))]
    pub(in crate::iwlwifi) fn model_expire_receive_aggregate(&mut self) {
        let now = narf_time::now_cycles().wrapping_add(narf_time::wall::ns_to_cycles(200_000_000));
        if let Some(d) = self
            .power
            .prepared
            .as_mut()
            .and_then(|p| p.mlme.data.as_mut())
        {
            d.each_receiver(|_, aggregate| {
                aggregate.pop(now);
            });
        }
    }
    pub(in crate::iwlwifi) fn station_wpa2_supported(&self) -> bool {
        self.security_api().is_ok()
    }
    #[cfg(any(test, feature = "kernel-test"))]
    pub(in crate::iwlwifi) fn model_expire_peer(&mut self) {
        self.power
            .prepared
            .as_mut()
            .unwrap()
            .mlme
            .data
            .as_mut()
            .unwrap()
            .last_peer =
            narf_time::now_cycles().wrapping_sub(narf_time::wall::ns_to_cycles(10_000_000_001));
    }
    #[cfg(any(test, feature = "kernel-test"))]
    pub(in crate::iwlwifi) fn model_after_alive(
        hardware: super::super::runtime::Hardware,
        firmware: &[u8],
    ) -> alloc::boxed::Box<Self> {
        // Precondition shared with mvm_boot_tests: firmware ALIVE/unified init
        // has completed. NVM/defaults below still use actual native commands.
        let parsed = super::super::parse_ucode(firmware).unwrap();
        alloc::boxed::Box::new(Self {
            hardware: alloc::boxed::Box::new(hardware),
            firmware: firmware.to_vec(),
            profile: super::super::gen2_profile::select(0xa0f0, 0x351, 0x10c000).unwrap(),
            phase: Phase::Starting,
            mac: None,
            nvm: None,
            beacons: Vec::new(),
            scan: super::scan::ScanContext::new(&parsed.api),
            channel: super::channel::ChannelContext::new(&parsed.api),
            peer: None,
            management_queue: None,
            power: super::power::Context::new(&parsed.api),
            security: super::rsna::Context::new(&parsed.api),
        })
    }
    #[cfg(any(test, feature = "kernel-test"))]
    pub(in crate::iwlwifi) async fn model_configure(&mut self) -> Result<(), &'static str> {
        self.configure([2; 6]).await
    }
    #[cfg(any(test, feature = "kernel-test"))]
    pub(in crate::iwlwifi) fn model_receive_queue_count(&self) -> u8 {
        self.hardware.receive_queue_count()
    }
    #[cfg(any(test, feature = "kernel-test"))]
    pub(in crate::iwlwifi) fn model_retained(&self) -> (usize, usize, usize) {
        super::super::runtime::model::retained(&self.hardware)
    }
    #[cfg(any(test, feature = "kernel-test"))]
    pub(in crate::iwlwifi) unsafe fn model_destroy(self: alloc::boxed::Box<Self>) {
        // SAFETY: only the private model calls this after dropping control work.
        unsafe { super::super::runtime::model::destroy(*self.hardware) };
    }
    pub(in crate::iwlwifi) fn bind_station_stop(&mut self, stop: Arc<AtomicBool>) {
        self.hardware.bind_station_stop(stop);
    }
    pub(in crate::iwlwifi) fn station_source(
        &self,
        firmware: narf_capabilities::Cap<narf_firmware::FirmwareBlob, narf_capabilities::Read>,
        master: bool,
    ) -> super::super::mvm_publication::Source {
        super::super::mvm_publication::Source {
            firmware,
            pci: self.hardware.authority(master),
        }
    }
    pub(in crate::iwlwifi) fn station_fail(&mut self) {
        self.power.phy.ba.clear_packets();
        self.hardware.fail();
        self.phase = Phase::Failed;
    }
    /// Firmware/transport restart of a failed owner, following Linux
    /// `mvm/ops.c::iwl_mvm_nic_restart` -> `iwl_mvm_restart_cleanup` ->
    /// `ieee80211_restart_hw` -> `iwl_mvm_up`: stop the device (DMA stop
    /// acknowledged, bus mastering cleared, every queue/command allocation
    /// replaced), reload the retained executable, rerun unified NVM and the
    /// awake-runtime defaults, then rebuild station state from scratch.
    ///
    /// Unlike mac80211's in-place reconfiguration, no association is
    /// replayed: firmware objects of the stopped instance (MAC, link, peer,
    /// queues, keys, BA sessions, PHY context) are discarded and the host
    /// station starts from `Configured`, so a new scan/join and RSNA must
    /// follow. Committed key PN floors survive in the retained history. The
    /// restarted device must report the same MAC address and NVM
    /// channels/chains/PHY; any change or failure leaves the owner failed.
    pub(in crate::iwlwifi) async fn recover(&mut self) -> Result<(), &'static str> {
        if !self.station_failed() {
            return Err("MVM recovery requires a failed owner");
        }
        let mac = self.mac.ok_or("MVM recovery before first configuration")?;
        // The pre-failure identity stays the reference for every attempt; a
        // rejected restart never replaces it with what it reported.
        let original = self.nvm.take().ok_or("MVM recovery before NVM")?;
        self.power.phy.ba.clear_packets();
        let result = self.recover_inner(mac, &original).await;
        if result.is_err() {
            self.hardware.fail();
            self.phase = Phase::Failed;
            self.mac = Some(mac);
            self.nvm = Some(original);
        }
        result
    }

    async fn recover_inner(
        &mut self,
        mac: [u8; 6],
        original: &super::super::station_api::Nvm,
    ) -> Result<(), &'static str> {
        self.restart_hardware(mac).await?;
        // DMA stop is acknowledged: retire installed keys into PN history.
        self.retire_security_after_reset()?;
        self.reset_after_hardware_restart()?;
        self.configure(mac).await?;
        let nvm = self.nvm.as_ref().ok_or("MVM recovery lost NVM")?;
        if nvm.channels != original.channels
            || nvm.tx_chains != original.tx_chains
            || nvm.rx_chains != original.rx_chains
            || nvm.phy != original.phy
            || nvm.he != original.he
        {
            return Err("MVM recovery changed NVM identity");
        }
        Ok(())
    }

    // Power embeds the large inline MLME context. Its fresh construction is
    // synchronous and must not share the recovery poll's transport temporaries.
    #[inline(never)]
    fn reset_after_hardware_restart(&mut self) -> Result<(), &'static str> {
        let parsed = super::super::parse_ucode(&self.firmware)
            .map_err(|_| "invalid retained MVM firmware")?;
        // Every per-association owner named firmware objects or DMA of the
        // stopped instance; the restart already released that DMA.
        self.beacons.clear();
        self.scan = super::scan::ScanContext::new(&parsed.api);
        self.channel = super::channel::ChannelContext::new(&parsed.api);
        self.peer = None;
        self.management_queue = None;
        self.power = super::power::Context::new(&parsed.api);
        self.mac = None;
        self.nvm = None;
        self.phase = Phase::Starting;
        Ok(())
    }

    /// System-suspend stop of an owner without a station (Linux
    /// `iwl_mvm_suspend` without WoWLAN: mac80211 has already quiesced and
    /// disconnected the interface, then `iwl_mvm_mac_stop` ->
    /// `iwl_mvm_stop_device` -> `iwl_trans_stop_device`). The owner is left
    /// failed; [`Self::recover`] performs the resume-time `iwl_mvm_up`.
    pub(in crate::iwlwifi) async fn suspend_transport(&mut self) -> Result<(), &'static str> {
        if self.phase != Phase::Configured && !self.station_failed() {
            return Err("MVM suspend with an active station owner");
        }
        self.power.phy.ba.clear_packets();
        self.phase = Phase::Failed;
        // The explicit RAM backend also uses the transport's retained stop
        // boundary. Marking it failed alone leaves P2P/session ownership
        // live and cannot stand in for terminal DMA retirement. The common
        // path invokes current device authority and retires native ownership
        // only after its backend's stop/BME-off proof succeeds.
        self.hardware.stop_for_suspend().await?;
        // DMA stop is acknowledged: no installed key can be used again.
        self.retire_security_after_reset()
    }

    async fn restart_hardware(&mut self, mac: [u8; 6]) -> Result<(), &'static str> {
        #[cfg(any(test, feature = "kernel-test"))]
        if super::super::runtime::model::is_model(&self.hardware) {
            return super::super::runtime::model::restart(&mut self.hardware);
        }
        let parsed = super::super::parse_ucode(&self.firmware)
            .map_err(|_| "invalid retained MVM firmware")?;
        if self.hardware.restart(&parsed).await? != mac {
            return Err("MVM recovery changed hardware MAC");
        }
        Ok(())
    }

    pub(in crate::iwlwifi) fn station_failed(&self) -> bool {
        self.hardware.is_failed() || self.phase == Phase::Failed
    }
    pub(in crate::iwlwifi) fn station_irq(&self) -> Option<u8> {
        self.hardware.irq_vector()
    }
    pub(in crate::iwlwifi) fn station_poll_idle(&mut self) -> Result<(), &'static str> {
        self.hardware.poll()?;
        self.hardware.notifications.clear();
        Ok(())
    }
    pub(in crate::iwlwifi) fn station_expired(&self) -> bool {
        self.power
            .prepared
            .as_ref()
            .and_then(|p| p.mlme.data.as_ref())
            .is_some_and(|d| {
                narf_time::now_cycles().wrapping_sub(d.last_peer)
                    > narf_time::wall::ns_to_cycles(10_000_000_000)
            })
    }
    pub(in crate::iwlwifi) fn station_information(&self, bssid: [u8; 6]) -> Option<Vec<u8>> {
        self.scan_information_elements(bssid).map(<[u8]>::to_vec)
    }
    pub(in crate::iwlwifi) fn station_power_fence(
        &mut self,
        domain: &RegulatoryDomain,
    ) -> Result<super::PowerFence, &'static str> {
        if !self.data_port_using(|| Ok(domain.clone())) {
            return Err("MVM controlled port not ready");
        }
        self.check_link_power(domain)?;
        self.power
            .prepared
            .as_ref()
            .ok_or("MVM power owner absent")?
            .fence()
    }
    pub(in crate::iwlwifi) fn station_needs_security(&self) -> bool {
        self.security.needs_service()
            || self.hardware.client_filter_pending()
            || !self.power.phy.actions.is_empty()
            || self.power.phy.ba.needs_work()
            || self.power_save_pending()
            || self.user_tx_power_pending()
            || self.channel_switch_pending()
    }
    pub(in crate::iwlwifi) fn station_defer_packet(&mut self, frame: Vec<u8>) {
        self.power
            .prepared
            .as_mut()
            .unwrap()
            .mlme
            .data
            .as_mut()
            .unwrap()
            .aggregate
            .defer_validated(frame);
    }
    pub(in crate::iwlwifi) async fn station_scan(
        &mut self,
        channels: &[u8],
        domain: &RegulatoryDomain,
    ) -> Result<Vec<narf_wireless::BssInfo>, &'static str> {
        self.passive_scan_in_domain(channels, domain).await
    }
    pub(in crate::iwlwifi) fn station_receive(
        &mut self,
        policy: impl FnMut() -> Result<RegulatoryDomain, &'static str> + Send,
    ) -> Result<Option<super::LegacyReceive>, &'static str> {
        self.receive_data_using(policy)
    }
    pub(in crate::iwlwifi) async fn station_send(
        &mut self,
        bytes: &[u8],
        assist: u32,
        policy: impl FnMut() -> Result<RegulatoryDomain, &'static str> + Send,
    ) -> Result<(), &'static str> {
        self.transmit_data_assisted(bytes, assist, policy).await
    }
    pub(in crate::iwlwifi) fn station_can_pipeline(&self) -> bool {
        self.ba_qualified()
    }
    pub(in crate::iwlwifi) async fn station_security(
        &mut self,
        nonce: impl FnMut() -> Result<[u8; 32], &'static str> + Send,
        policy: impl FnMut() -> Result<RegulatoryDomain, &'static str> + Send,
    ) -> Result<(), &'static str> {
        let mut policy = policy;
        if self.hardware.p2p_client_native().is_some() {
            self.check_link_power(&policy()?)?;
            self.hardware.service_p2p_client().await?;
        }
        self.service_ba(&mut policy).await?;
        self.service_phy_actions(&mut policy).await?;
        if let Some(frame) = self.receive_data_inner(&mut policy)? {
            match frame {
                super::LegacyReceive::Ethernet(frame) | super::LegacyReceive::Checked(frame, _) => {
                    self.power
                        .prepared
                        .as_mut()
                        .unwrap()
                        .mlme
                        .data
                        .as_mut()
                        .unwrap()
                        .aggregate
                        .defer_validated(frame)
                }
                super::LegacyReceive::Eapol(_) => {
                    return self.data_failed("MVM control lost native RSNA owner")
                }
            }
        }
        if self.security.needs_service() {
            self.service_security_using(nonce, &mut policy).await?;
        }
        // The followed channel switch (mvm_csa.rs), the user TX power
        // limit, then mvm/power.c iwl_mvm_power_update_mac once the port or
        // PS state changed.
        self.service_channel_switch(&mut policy).await?;
        self.service_user_tx_power(&mut policy).await?;
        self.service_power_save(&mut policy).await
    }

    pub(in crate::iwlwifi) fn select_client(
        &mut self,
        bssid: [u8; 6],
        ssid: &[u8],
        channel: u8,
        elements: &[u8],
        role: narf_net::native_emission::Lifetime,
    ) -> Result<(), &'static str> {
        if self.phase != Phase::Configured {
            return Err("MVM client requires configured original owner");
        }
        let beacon = self
            .beacons
            .iter()
            .find(|b| b.bssid == bssid && b.ssid == ssid && b.channel == channel)
            .ok_or("MVM client current observed GO absent")?;
        let plan = super::super::p2p_client::Plan::new(
            self.mac.ok_or("MVM client native MAC absent")?,
            beacon,
            elements,
        )?;
        self.hardware.install_p2p_client(plan, role)?;
        Ok(())
    }
    #[allow(clippy::too_many_arguments)]
    pub(in crate::iwlwifi) async fn station_join(
        &mut self,
        bssid: [u8; 6],
        ssid: &[u8],
        channel: u8,
        elements: &[u8],
        credential: Credential,
        source: super::power::TxPowerSource,
        stop: Arc<AtomicBool>,
        mut policy: impl FnMut() -> Result<RegulatoryDomain, &'static str> + Send,
        mut nonce: impl FnMut() -> Result<[u8; 32], &'static str> + Send,
    ) -> Result<(), &'static str> {
        let mode = credential.mode();
        self.station_prepare(
            bssid,
            ssid,
            channel,
            Some((mode, elements)),
            source,
            stop,
            &mut policy,
        )
        .await?;
        let authenticated = match &credential {
            Credential::Sae(password) => {
                let ssid_owned = ssid.to_vec();
                future_heap::build(|| {
                    self.authenticate_sae_using(
                        ssid,
                        elements,
                        narf_wireless::association::SaePwe::Both,
                        |join, own, peer| {
                            super::pmf::fresh_session(join, &ssid_owned, password, own, peer)
                        },
                        &mut policy,
                    )
                })
                .await?
            }
            _ => future_heap::build(|| self.authenticate_open_using(&mut policy)).await?,
        };
        if authenticated.status != 0 {
            return Err("MVM AP refused authentication");
        }
        future_heap::build(|| self.associate_elements_using(ssid, mode, elements, &mut policy))
            .await?;
        future_heap::build(|| self.prepare_data_using(&mut policy)).await?;
        match credential {
            Credential::Psk(pmk) => {
                future_heap::build(|| self.secure_using(*pmk, &mut nonce, &mut policy)).await?
            }
            Credential::Sae(_) => {
                future_heap::build(|| self.secure_sae_using(&mut nonce, &mut policy)).await?
            }
            Credential::External(security) => {
                future_heap::build(|| self.secure_external_using(&security, &mut policy)).await?
            }
            Credential::Open => {}
        }
        if !self.data_port_using(&mut policy) {
            return Err("MVM station native controlled port not completed");
        }
        // The power state of the authorized station belongs to the join, not
        // to later maintenance (mvm_ps.rs).
        future_heap::build(|| self.authorize_power_save(&mut policy)).await
    }

    /// The join up to the active link (`ieee80211_prep_connection`: PHY
    /// context, AP station, management queue, link power, MAC/link
    /// activation), before any frame goes to the AP. `security` is the
    /// join's admission check; userspace MLME (mvm_mlme.rs) prepares at
    /// AUTHENTICATE without it, before userspace names its security.
    #[allow(clippy::too_many_arguments)]
    pub(in crate::iwlwifi) async fn station_prepare(
        &mut self,
        bssid: [u8; 6],
        ssid: &[u8],
        channel: u8,
        security: Option<(SecurityMode, &[u8])>,
        source: super::power::TxPowerSource,
        stop: Arc<AtomicBool>,
        mut policy: impl FnMut() -> Result<RegulatoryDomain, &'static str> + Send,
    ) -> Result<(), &'static str> {
        if self.phase != Phase::Configured {
            return Err("MVM station requires configured scan owner");
        }
        let beacon = self
            .beacons
            .iter()
            .find(|b| b.bssid == bssid && b.channel == channel && b.ssid == ssid)
            .ok_or("MVM station BSS not observed")?;
        let bss = Bss {
            bssid,
            ssid: beacon.ssid.clone(),
            channel,
            band: None,
            signal_dbm: None,
            capability: beacon.capabilities,
            beacon_interval: beacon.interval,
            information_elements: beacon.information_elements.clone(),
        };
        if let Some((mode, elements)) = security {
            self.station_plan(&bss, ssid, mode, elements, self.power.phy.offered.is_some())?;
        }
        if let (Some(client), Some(binding)) = (self.hardware.p2p_client_native(), source.binding())
        {
            if self.client_power_request(&client.plan)?.binding != binding {
                return Err("MVM client signed source differs from actual original program");
            }
        }
        // Decode and bind the power input BEFORE the first PHY/queue
        // publication. No missing/malformed board asset consumes a lifecycle.
        {
            let mut prepared = super::power::parse_retained(
                source.probe(),
                self.mac.unwrap(),
                channel,
                self.power.phy.emission(),
            )?;
            prepared.bind_span(self.power.phy.span());
            prepared.bind_client(self.hardware.p2p_client_native())?;
            prepared.host_ceiling(&policy()?)?;
        }
        if self.hardware.p2p_client_native().is_some() {
            let epoch = self.hardware.close_receive_epoch()?;
            future_heap::build(|| self.hardware.prepare_p2p_client()).await?;
            self.hardware.commit_receive_epoch(epoch)?;
        }
        // Each original child future retains its own source/receipt and
        // cancellation rules. Keep those large state machines out of this
        // orchestration poll rather than storing all variants inline.
        {
            let domain = policy()?;
            future_heap::build(|| self.prepare_channel_in_domain(channel, &domain)).await?;
        }
        {
            let domain = policy()?;
            future_heap::build(|| self.prepare_peer_in_domain(bssid, &domain)).await?;
        }
        future_heap::build(|| self.prepare_management_queue()).await?;
        future_heap::build(|| self.prepare_power_using(source, &mut policy)).await?;
        self.power.prepared.as_mut().unwrap().stop = Some(stop);
        future_heap::build(|| self.activate_link_using(&mut policy)).await?;
        Ok(())
    }

    /// Every transition consumes the preceding native terminal receipt. A
    /// partially pending/failed owner is quarantined, never reconstructed.
    /// A completed association first tells its AP (§3.25 over-air
    /// deauthentication) when current emission authority still exists.
    pub(in crate::iwlwifi) async fn station_close(
        &mut self,
        mut policy: impl FnMut() -> Result<RegulatoryDomain, &'static str> + Send,
    ) -> Result<(), &'static str> {
        if self.phase == Phase::DataPrepared {
            // A userspace DEAUTHENTICATE/DISASSOCIATE names its own frame
            // (mvm_mlme.rs); CONNECT leaves with reason 3.
            let leave = self
                .power
                .prepared
                .as_mut()
                .and_then(|prepared| prepared.mlme.leave.take())
                .unwrap_or(Some((
                    super::assoc::DEAUTHENTICATION,
                    super::assoc::DEAUTH_LEAVING,
                )));
            if let Some((subtype, reason)) = leave {
                self.leave_using(subtype, reason, &mut policy).await?;
            }
            self.release_legacy_data().await?;
        }
        if self.phase == Phase::Associated {
            self.clear_association().await?;
        }
        if self.phase == Phase::LinkActive {
            self.deactivate_link().await?;
        }
        if self.phase == Phase::TransmitPowerPrepared {
            self.release_transmit_power()?;
        }
        if self.phase == Phase::ManagementQueuePrepared {
            self.release_management_queue().await?;
        }
        if self.phase == Phase::PeerPrepared {
            self.release_ap_peer().await?;
        }
        if self.phase == Phase::ChannelPrepared {
            self.release_inactive_channel().await?;
        }
        if self.phase != Phase::Configured {
            return Err("MVM station close has uncertain native owner");
        }
        self.hardware.restore_p2p_client_default().await?;
        Ok(())
    }
}
