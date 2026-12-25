// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/mediatek/mt76/. See LICENSES.md.

//! Native AP BSS/beacon command ownership. No host carrier/packet admission
//! is inferred from command completion; the interface publishes separately.
use super::{station::Command, Backend, Error, RadioInfo, Session, Stage, State};
use crate::mt7921::{ap_wire, association::ap::Plan, channel, cmd};
use crate::platform::ap_control::{ApControlAuthority, ApInterfaceIdentity};
use alloc::{sync::Arc, vec};
use core::future::Future;
use narf_wireless::ApConfig;

#[derive(Debug)]
pub(super) struct Owner {
    pub info: RadioInfo,
    pub plan: Arc<Plan>,
    pub identity: ApInterfaceIdentity,
    pub peers: super::ap_peer::Peers,
    pub default_group: Option<u8>,
    pub pending_plan: Option<Arc<Plan>>,
    pub events: alloc::collections::VecDeque<ApRxEvent>,
    pub start_settings: Option<narf_wireless::ApStartSettings>,
    pub activated: bool,
    /// Actual request authority survives a dropped borrowed waiter until
    /// host publication or verified cleanup. It grants no new frame owner.
    pub pending: Option<Arc<ApControlAuthority>>,
    /// A concurrent GO's receive floor (`go_link`): the shared capture
    /// epoch of its own last fence. The home AP admits only the current
    /// epoch; a GO admits `floor..=current`, since the live home station's
    /// fences move the shared epoch without fencing the GO.
    pub floor: u64,
    /// The GO renewed while the shared capture stayed open for the home
    /// station; it renews again before its port reopens.
    pub fenced: bool,
    /// Copies of this GO drained from the shared ring by the home station.
    pub demuxed: alloc::collections::VecDeque<super::CapturedData>,
    /// The station that the AP frame in the hardware goes to; `None` for a
    /// group frame. One AP frame at most is in the hardware.
    pub tx_peer: Option<[u8; 6]>,
}
impl Owner {
    /// The AP frame in the hardware is done (`mt7921_mac_tx_free`, then
    /// `ieee80211_tx_status_ext`): count it for its station, and report a
    /// station that lost too many (`cfg80211_cqm_pktloss_notify`).
    pub fn frame_done(&mut self, status: u8, acked: bool, now: u64) {
        let Some(mac) = self.tx_peer.take() else {
            return;
        };
        let Some(peer) = self.peers.get_mut(mac) else {
            return;
        };
        peer.tx.failed = peer.tx.failed.saturating_add(u32::from(status != 0));
        if let Some(packets) = peer.tx.frame_done(acked, now) {
            if self.events.len() < MAX_EVENTS {
                self.events.push_back(ApRxEvent {
                    epoch: 0,
                    event: ApEvent::PacketLoss { peer: mac, packets },
                });
            }
        }
    }
}
/// Radio input is untrusted and cannot allocate an unbounded notification
/// backlog.
const MAX_EVENTS: usize = 64;

impl<B: Backend> Session<B> {
    pub(super) async fn start_ap_with_settings(
        &mut self,
        authority: Arc<ApControlAuthority>,
        config: ApConfig,
        settings: narf_wireless::ApStartSettings,
    ) -> Result<(), Error> {
        validate_settings(&config, &settings)?;
        self.start_ap(authority.clone(), config).await?;
        if let Err(error) = self.check_ap_request(&authority) {
            return Err(self.ap_peer_failure(error).await);
        }
        self.ap_owner.as_mut().ok_or(Error::Busy)?.start_settings = Some(settings);
        Ok(())
    }
    pub(super) async fn start_ap(
        &mut self,
        authority: Arc<ApControlAuthority>,
        config: ApConfig,
    ) -> Result<(), Error> {
        // The home AP's takeover reset would retire a concurrent GO.
        if self.p2p_rf_busy() || self.go.is_some() {
            return Err(Error::Busy);
        }
        let info = match self.state {
            State::RadioReady(info) | State::ScanReady(info) => info,
            _ => return Err(Error::Busy),
        };
        if !authority.has_reservation() {
            return Err(Error::Authority);
        }
        let identity = authority.identity().map_err(|_| Error::Authority)?;
        if identity.mac() != info.capabilities.mac {
            return Err(Error::Authority);
        }
        let policy = self.backend.regulatory_domain()?;
        // Reject malformed/unsupported templates before any hardware write.
        let _ = Plan::prepare(info, config.clone(), &policy)?;
        self.renew_receive_epoch()?;
        // AP takeover cannot reuse a station/monitor key/FIFO generation.
        // Cleanup has its existing current device grant and continues even
        // if a requester loses administrative authority while resetting.
        let info = self.recover(info.capabilities.mac).await?;
        authority.current().map_err(|_| Error::Authority)?;
        let policy = self.backend.regulatory_domain()?;
        let mut plan = Plan::prepare(info, config, &policy)?;
        // mac80211 ieee80211_setup_sdata: P2P_GO is an AP vif with vif->p2p.
        if authority.mode() == 9 {
            plan.network = crate::mt7921::p2p_wire::Network::P2p;
        }
        let plan = Arc::new(plan);
        self.backend.check_tx_permission(plan.permission)?;
        // WFSYS recovery recycled backend capture metadata. Bind the new
        // BSS to a new actual copy-time epoch, after that retirement.
        self.renew_receive_epoch()?;
        self.ap_owner = Some(Owner {
            info,
            plan: plan.clone(),
            identity,
            peers: super::ap_peer::Peers::default(),
            default_group: None,
            pending_plan: None,
            events: alloc::collections::VecDeque::new(),
            start_settings: None,
            activated: false,
            pending: Some(authority.clone()),
            floor: 0,
            fenced: false,
            demuxed: alloc::collections::VecDeque::new(),
            tx_peer: None,
        });
        self.stage(Stage::ApStart);
        self.boot_started = Some(self.backend.now_ns());
        let result = self
            .start_ap_inner(info, &plan, &authority, true)
            .await
            .and_then(|_| self.check_ap_request(&authority));
        self.boot_started = None;
        if let Err(error) = result {
            self.state = State::Failed {
                stage: Stage::ApStart,
                error,
            };
            let _ = self.recover(info.capabilities.mac).await;
            return Err(error);
        }
        self.state = State::AccessPoint {
            info,
            frequency_mhz: plan.config.frequency_mhz,
        };
        Ok(())
    }

    /// `tune` = false for a GO beside a live home station on the same
    /// channel: the device-global MAC init, RX path, CE country/power,
    /// channel switch and slot timing stay the home owner's (Linux
    /// `mt7921_start_ap` touches only the vif's BSS/BMC/beacon; the shared
    /// chanctx is not re-tuned).
    pub(super) async fn start_ap_inner(
        &mut self,
        info: RadioInfo,
        plan: &Plan,
        authority: &ApControlAuthority,
        tune: bool,
    ) -> Result<(), Error> {
        let mut dev = [0; 16];
        cmd::encode_uni_dev_info_update(plan.vif.omac(), 0, true, plan.own, &mut dev)
            .ok_or(Error::Bounds)?;
        self.ap_exchange(authority, Command::Unified { id: 1 }, &dev)
            .await?;
        self.ap_exchange(
            authority,
            Command::Unified { id: 2 },
            &role_bss(plan, false)?,
        )
        .await?;
        let mut receive = [0; 76];
        receive[0] = 1;
        receive[1] = 1;
        receive[3] = info.capabilities.phy.spatial_streams.min(2);
        receive[4] = (1 << receive[3]) - 1;
        if tune {
            self.ap_exchange(
                authority,
                Command::Extended {
                    id: 0x46,
                    query: false,
                },
                &[1, 0, 0, 0],
            )
            .await?;
            self.ap_exchange(
                authority,
                Command::Extended {
                    id: 0x4e,
                    query: false,
                },
                &receive,
            )
            .await?;

            let band = if plan.five_ghz {
                channel::Band::Ghz5
            } else {
                channel::Band::Ghz2
            };
            let mut domain = vec![0; 20];
            domain[..2].copy_from_slice(&plan.permission.country);
            domain[4..7].fill(1);
            domain[7 + usize::from(band.scan_tag())] = 1;
            domain[12..14].copy_from_slice(&u16::from(plan.channel).to_le_bytes());
            self.ap_notify(
                authority,
                Command::Ce {
                    id: 0x0f,
                    query: false,
                },
                &domain,
            )
            .await?;
            let limits = plan
                .permission
                .rate_limits_for_paths(info.capabilities.phy.spatial_streams)
                .ok_or(Error::Authority)?;
            self.ap_notify(
                authority,
                Command::Ce {
                    id: 0x5d,
                    query: false,
                },
                &limits,
            )
            .await?;
            self.confirm_command_progress().await?;
            self.check_ap_request(authority)?;
            let mut switch = [0; cmd::CHANNEL_SWITCH_SIZE];
            cmd::encode_channel_switch(
                plan.channel,
                plan.channel,
                0,
                1,
                receive[4],
                band.switch_tag(),
                &mut switch,
            )
            .ok_or(Error::Bounds)?;
            self.ap_exchange(
                authority,
                Command::Extended {
                    id: crate::mt7921::regs::MCU_EXT_CMD_CHANNEL_SWITCH,
                    query: false,
                },
                &switch,
            )
            .await?;
            self.check_ap_request(authority)?;
            self.backend.pause_ap_timing()?;
            let paused = self.backend.now_ns();
            self.wait(20, |backend| {
                Ok((backend.now_ns().saturating_sub(paused) >= 1_000).then_some(()))
            })
            .await?;
            self.check_ap_request(authority)?;
            let short_slot =
                u16::from_le_bytes(plan.config.beacon_head[34..36].try_into().unwrap()) & (1 << 10)
                    != 0;
            self.backend.finish_ap_timing(plan.five_ghz, short_slot)?;
            self.check_ap_request(authority)?;
        }
        let bss = role_bss(plan, true)?;
        self.ap_exchange(authority, Command::Unified { id: 2 }, &bss)
            .await?;
        self.ap_exchange(
            authority,
            Command::Unified { id: 2 },
            &crate::mt7921::vif_slots::on_bss(
                plan.vif,
                ap_wire::rlm(plan.channel, plan.five_ghz, receive[4]),
            ),
        )
        .await?;
        // Both CE commands are no-response native submissions. PSE echo
        // bounds their progress; it is not an invented firmware ACK.
        self.ap_notify(
            authority,
            Command::Ce {
                id: ap_wire::CE_BSS_ABORT,
                query: false,
            },
            &crate::mt7921::vif_slots::on_bss(plan.vif, [0; 4]),
        )
        .await?;
        self.ap_notify(
            authority,
            Command::Ce {
                id: ap_wire::CE_BSS_CONNECTED,
                query: false,
            },
            &crate::mt7921::vif_slots::on_bss(
                plan.vif,
                ap_wire::bss_connected(
                    plan.config.beacon_interval as u16,
                    plan.config.dtim_period as u8,
                ),
            ),
        )
        .await?;
        self.confirm_command_progress().await?;
        self.check_ap_request(authority)?;
        self.ap_exchange(
            authority,
            Command::Unified { id: 3 },
            &ap_wire::group_on(plan.vif),
        )
        .await?;
        self.ap_exchange(
            authority,
            Command::Unified { id: 2 },
            &ap_wire::beacon_on(plan.vif, &plan.beacon, plan.tim_offset, None, plan.rate)?,
        )
        .await?;
        Ok(())
    }

    pub(super) async fn stop_ap(&mut self, authority: &ApControlAuthority) -> Result<(), Error> {
        authority.current().map_err(|_| Error::Authority)?;
        self.stop_ap_owned().await
    }

    /// Cleanup also serves admin-DOWN, suspend and hot removal; it uses
    /// the existing device owner, never a newly manufactured admin grant.
    pub(super) async fn stop_ap_owned(&mut self) -> Result<(), Error> {
        let Some(owner) = self.ap_owner.as_ref() else {
            return if matches!(self.state, State::RadioReady(_)) {
                Ok(())
            } else {
                Err(Error::Busy)
            };
        };
        let plan = owner.plan.clone();
        let info = owner.info;
        self.renew_receive_epoch()?;
        self.stage(Stage::ApStop);
        let result = async {
            self.notify(
                Command::Ce {
                    id: ap_wire::CE_BSS_ABORT,
                    query: false,
                },
                &crate::mt7921::vif_slots::on_bss(plan.vif, [0; 4]),
            )
            .await?;
            self.confirm_command_progress().await?;
            self.exchange(Command::Unified { id: 2 }, &role_bss(&plan, false)?)
                .await?;
            // Stop/reset, rather than a bare command ACK, retires every
            // old AP key/FIFO/packet owner before another role may run.
            self.recover(info.capabilities.mac).await.map(|_| ())
        }
        .await;
        if let Err(error) = result {
            self.state = State::Failed {
                stage: Stage::ApStop,
                error,
            };
            let _ = self.recover(info.capabilities.mac).await;
            return Err(error);
        }
        Ok(())
    }

    pub(super) fn check_ap_request(&self, authority: &ApControlAuthority) -> Result<(), Error> {
        if self.p2p_rf_busy() {
            return Err(Error::Busy);
        }
        authority.current().map_err(|_| Error::Authority)?;
        let owner = self.ap_owner.as_ref().ok_or(Error::Busy)?;
        owner.identity.current().map_err(|_| Error::Authority)?;
        self.backend.check_tx_permission(owner.plan.permission)
    }

    async fn ap_exchange(
        &mut self,
        authority: &ApControlAuthority,
        command: Command,
        body: &[u8],
    ) -> Result<(), Error> {
        self.check_ap_request(authority)?;
        let result = {
            let mut pending = alloc::boxed::Box::pin(self.exchange(command, body));
            core::future::poll_fn(|cx| {
                if authority.current().is_err() {
                    return core::task::Poll::Ready(Err(Error::Authority));
                }
                pending.as_mut().poll(cx)
            })
            .await
        };
        result?;
        self.check_ap_request(authority)
    }
    async fn ap_notify(
        &mut self,
        authority: &ApControlAuthority,
        command: Command,
        body: &[u8],
    ) -> Result<(), Error> {
        self.check_ap_request(authority)?;
        self.notify(command, body).await?;
        self.check_ap_request(authority)
    }
}

#[path = "ap_beacon.rs"]
mod beacon;
#[path = "ap_control_tx.rs"]
mod control_tx;
#[path = "ap_data.rs"]
mod data;
#[path = "ap_key_session.rs"]
mod keys;
#[path = "ap_management.rs"]
mod management;
#[path = "ap_peer_session.rs"]
mod peer;

/// Native RX copy identity must be rechecked after releasing driver locks
/// and before calling the shared typed exact-source publication API.
#[derive(Debug)]
pub(crate) struct ApRxEvent {
    pub epoch: u64,
    pub event: ApEvent,
}
#[derive(Debug)]
pub(crate) enum ApEvent {
    Management {
        frequency_mhz: u32,
        signal_dbm: Option<i8>,
        frame: alloc::vec::Vec<u8>,
    },
    Control {
        peer: [u8; 6],
        ethertype: u16,
        pdu: alloc::vec::Vec<u8>,
        unencrypted: bool,
    },
    /// `cfg80211_cqm_pktloss_notify`: `peer` did not acknowledge the last
    /// `packets` frames.
    PacketLoss { peer: [u8; 6], packets: u32 },
}

/// The supported START settings: open system, CCMP-128/PSK WPA2 or open,
/// EAPOL over nl80211 when protected.
pub(super) fn validate_settings(
    config: &ApConfig,
    settings: &narf_wireless::ApStartSettings,
) -> Result<(), Error> {
    if settings.auth_type.is_some_and(|kind| kind != 0) || settings.control_port.ethertype != 0x888e
    {
        return Err(Error::UnsupportedFirmware);
    }
    if config.privacy {
        if settings.wpa_versions.is_some_and(|v| v != 2)
            || settings
                .pairwise_ciphers
                .as_ref()
                .is_some_and(|v| v.as_slice() != [0x000fac04])
            || settings.group_cipher.is_some_and(|v| v != 0x000fac04)
            || settings
                .akms
                .as_ref()
                .is_some_and(|v| v.as_slice() != [0x000fac02])
            || !settings.control_port.enabled
            || !settings.control_port.over_nl80211
        {
            return Err(Error::UnsupportedFirmware);
        }
    } else if settings.wpa_versions.is_some_and(|v| v != 0)
        || settings
            .pairwise_ciphers
            .as_ref()
            .is_some_and(|v| !v.is_empty())
        || settings.group_cipher.is_some_and(|v| v != 0)
        || settings.akms.as_ref().is_some_and(|v| !v.is_empty())
    {
        return Err(Error::UnsupportedFirmware);
    }
    Ok(())
}

/// Linux mt76_connac_mcu_uni_add_bss for the AP vif: the infrastructure AP
/// BSS-basic request, with `vif->p2p` selecting CONNECTION_P2P_GO.
pub(super) fn role_bss(plan: &Plan, enable: bool) -> Result<[u8; 44], Error> {
    let mut bss = ap_wire::bss_on(
        plan.vif,
        plan.own,
        plan.config.beacon_interval as u16,
        plan.config.dtim_period as u8,
        plan.five_ghz,
        enable,
        false,
    )?;
    crate::mt7921::p2p_wire::group_bss(&mut bss, plan.network)?;
    Ok(bss)
}
