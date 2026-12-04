// SPDX-License-Identifier: GPL-2.0-only OR BSD-3-Clause
// SPDX-FileCopyrightText: NARF contributors

// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.
//! WoWLAN conversation of the Gen3 MLD-API station: Linux
//! `mvm/d3.c::{__iwl_mvm_suspend, iwl_mvm_wowlan_config,
//! iwl_mvm_wowlan_config_key_params, __iwl_mvm_resume,
//! iwl_mvm_query_wakeup_reasons, iwl_mvm_setup_connection_keep}` for AX210
//! API89 and `mld/d3.c::{iwl_mld_wowlan_config,
//! iwl_mld_suspend_send_security_cmds, iwl_mld_wowlan_resume,
//! iwl_mld_process_wowlan_status, iwl_mld_update_sec_keys,
//! iwl_mld_process_rsc_notification}` for Bz/Sc, on the unified image.
//!
//! Suspend keeps the firmware association, hands it the host's per-TID
//! replay floors (and, mvm only, the QoS sequence numbers), the KEK/KCK for
//! GTK rekeying, the triggers and the ARP/NS offload, then moves the
//! transport into D3 (runtime_d3.rs). Resume restores the counters firmware
//! reports, adopts the keys it negotiated without any key command (firmware
//! already holds them: `iwl_mvm_mac_set_key` returns early in D3, mld
//! tracks them only), and keeps the association only when Linux would.
use super::super::mld_d3::{self, Api, OpMode};
use super::super::mvm_d3::{self as d3, Wake, WakeReport, WakeStatus};
use super::*;

/// `IWL_MVM_D3_NOTIF_TIMEOUT` (HZ / 3); mld uses the same bound.
const NOTIF_TIMEOUT_MS: u64 = 333;
/// The access category whose queue carries the offload TID 0
/// (`qos::TIDS[1] == 0`; also the non-QoS data queue).
const OFFLOAD_AC: usize = 1;

/// What one suspend handed firmware, needed again on resume.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(in crate::iwlwifi) struct Handoff {
    /// WOWLAN_KEK_KCK_MATERIAL was sent (`rekey_data.valid`).
    pub rekey: bool,
    /// The TID 0 sequence number firmware continues from: the handed
    /// `qos_seq` (mvm v6) or the one after the host's last TID 0 frame
    /// (mld v7 carries no sequence numbers).
    pub tid0_next: u16,
}

/// Outcome of one WoWLAN resume conversation.
#[derive(Debug)]
pub(in crate::iwlwifi) struct Resumed {
    /// `ieee80211_report_wowlan_wakeup`.
    pub report: WakeReport,
    /// The association and every restored counter remain valid. False
    /// means `ieee80211_resume_disconnect` and the full restart.
    pub keep: bool,
    /// Firmware rekeyed and the host adopted it: the replay counter for
    /// `ieee80211_gtk_rekey_notify`.
    pub rekey_replay: Option<u64>,
}

impl Connection {
    /// The host's last TID 0 data sequence number, for mld's resume.
    pub(super) fn note_tid0(&mut self, queue: u16) {
        if Some(queue) == self.data_queues[OFFLOAD_AC] {
            self.wowlan_tid0 = Some(self.sequence & 0xfff);
        }
    }

    /// `iwl_mvm_get_bss_vif` with `ap_sta_id` / `bss_vif->cfg.assoc`: an
    /// authorized station whose counters fit `iwl_wowlan_all_rsc_tsc_v5`
    /// (at most two GTKs). An MLD association qualifies while its
    /// association link serves alone once EMLSR is blocked
    /// (connection_mlo_wowlan.rs); a P2P client is not covered and takes
    /// the ordinary suspend instead.
    pub(in crate::iwlwifi) fn wowlan_eligible(&self) -> bool {
        self.port_authorized()
            && self.wowlan_mld_ready()
            && self.client.is_none()
            && self.data_queues[OFFLOAD_AC].is_some()
            && self.group_keys.iter().flatten().count() <= 2
    }

    /// Facts WOWLAN_CONFIGURATION carries: the AP station (fw id 0 of the
    /// single-link station), `ht_cap.ht_supported`, `ap_sta->mfp` and the
    /// next QoS sequence number (one host counter serves every TID).
    fn wowlan_station(&self) -> d3::Station {
        let next = (self.sequence & 0xfff) << 4;
        d3::Station {
            sta_id: 0,
            ht: matches!(self.phy.mode, 1 | 2),
            mfp: self.pmf_negotiated,
            next_qos_seq: [next; 8],
        }
    }

    /// `iwl_mvm_wowlan_get_rsc_v5_data` / `iwl_mld_suspend_key_data_iter`:
    /// the PTK floor is the maximum over every RX queue
    /// (`iwl_mvm_find_max_pn`, `iwl_mld_suspend_set_ucast_pn`), the
    /// non-QoS slot folded into TID 0 as both sides check it there.
    fn wowlan_counters(&self) -> d3::Counters {
        let fold = |floors: [u64; 17]| {
            let mut tids = [0u64; 8];
            tids.copy_from_slice(&floors[..8]);
            tids[0] = tids[0].max(floors[16]);
            tids
        };
        let merged = |pick: &dyn Fn(&frame_api::Replay) -> [u64; 17]| {
            let mut floors = pick(&self.replay);
            for rx in &self.extra_rx {
                for (floor, pn) in floors.iter_mut().zip(pick(&rx.replay)) {
                    *floor = (*floor).max(pn);
                }
            }
            fold(floors)
        };
        let ptk = self
            .pairwise_key
            .as_ref()
            .map(|_| merged(&|replay| replay.pairwise));
        let gtks = (0..4)
            .filter(|&id| self.group_keys[id].is_some() && self.replay.group_valid[id])
            .map(|id| (id as u8, merged(&|replay| replay.group[id])))
            .collect();
        d3::Counters { ptk, gtks }
    }

    /// WOWLAN_KEK_KCK_MATERIAL v4 for the RSNA (`rekey_data.valid`): the
    /// in-driver supplicant's PTK KCK/KEK, or an external supplicant's
    /// `set_rekey_data` for this BSS; the GTK/IGTK ciphers as the key
    /// iterators report them. `None` sends no command (open BSS).
    fn wowlan_rekey(
        &self,
        external: Option<&d3::RekeyMaterial>,
        sta_id: u8,
    ) -> Option<Zeroizing<[u8; 96]>> {
        let mut material = match (&self.security, external) {
            (Some(session), _) => {
                let (kck, kek, replay, akm) = session.rekey_offload()?;
                d3::RekeyMaterial::new(kck, kek, replay, akm)?
            }
            (None, Some(external)) if self.external.is_some() => external.clone(),
            _ => return None,
        };
        material.gtk_cipher = self
            .group_keys
            .iter()
            .flatten()
            .next()
            .map_or(0, |key| d3::key_type_cipher(key.cipher()));
        material.igtk_cipher = self
            .mfp
            .active
            .as_ref()
            .map_or(0, |key| d3::key_type_cipher(key.cipher()));
        Some(d3::kek_kck_material_v4(sta_id, &material))
    }

    /// Suspend with WoWLAN. mac80211 has flushed the queues
    /// (`ieee80211_flush_queues`), which `drain_transmits` performs. The
    /// command order is the op-mode's: mvm sends the key parameters before
    /// WOWLAN_CONFIGURATION v6, mld sends WOWLAN_CONFIGURATION v7 first;
    /// then patterns, protocol offload and D3_CONFIG_CMD last ("this
    /// switches firmware state"; mvm's ten-second minimum sleep, mld's
    /// zeroed `iwl_d3_manager_config`).
    pub(in crate::iwlwifi) async fn wowlan_suspend(
        &mut self,
        hw: &mut Hardware,
        wake: &Wake,
        api: &Api,
        external: Option<&d3::RekeyMaterial>,
        mac: [u8; 6],
    ) -> Result<Handoff, &'static str> {
        if !self.wowlan_eligible() {
            return Err("Gen3 WoWLAN requires an authorized single-link station");
        }
        // mld iwl_mld_wowlan_config: EMLSR blocked first (one link STA).
        crate::future_heap::build(|| self.wowlan_block_emlsr(hw)).await?;
        hw.drain_transmits().await?;
        let station = self.wowlan_station();
        let rsc = d3::rsc_tsc_v5(station.sta_id, &self.wowlan_counters())?;
        let rekey = api
            .base
            .rekey
            .then(|| self.wowlan_rekey(external, station.sta_id))
            .flatten();
        if api.op == OpMode::Mld {
            let config = mld_d3::configuration_v7(wake, &station);
            hw.command(0, d3::WOWLAN_CONFIGURATION, &config).await?;
        }
        if let Some(rsc) = &rsc {
            hw.command(0, d3::WOWLAN_TSC_RSC_PARAM, rsc).await?;
        }
        if let Some(material) = &rekey {
            hw.command(0, d3::WOWLAN_KEK_KCK_MATERIAL, &material[..])
                .await?;
        }
        if api.op == OpMode::Mvm {
            let config = d3::configuration_v6(wake, &station);
            hw.command(0, d3::WOWLAN_CONFIGURATION, &config).await?;
        }
        if let Some(patterns) = d3::patterns_v3(station.sta_id, &wake.patterns) {
            hw.command(0, d3::WOWLAN_PATTERNS, &patterns).await?;
        }
        let offload = d3::proto_offload_v4(station.sta_id, &api.base, mac, &wake.addresses);
        hw.command(0, d3::PROT_OFFLOAD_CONFIG_CMD, &offload).await?;
        let d3_config = match api.op {
            OpMode::Mvm => d3::d3_config(),
            OpMode::Mld => [0; 12],
        };
        hw.command(0, d3::D3_CONFIG_CMD, &d3_config).await?;
        hw.d3_suspend().await?;
        Ok(Handoff {
            rekey: rekey.is_some(),
            tid0_next: match api.op {
                OpMode::Mvm => self.sequence & 0xfff,
                OpMode::Mld => self.wowlan_tid0.map_or(0, |last| (last + 1) & 0xfff),
            },
        })
    }

    /// `__iwl_mvm_resume` / `iwl_mld_wowlan_resume`. An `Err` means the
    /// transport or a notification did not come back: the caller restarts
    /// exactly as for `keep == false` (no report).
    pub(in crate::iwlwifi) async fn wowlan_resume(
        &mut self,
        hw: &mut Hardware,
        api: &Api,
        handoff: Handoff,
    ) -> Result<Resumed, &'static str> {
        let (status, packet, reset) = Self::wowlan_notifications(hw, api).await?;
        // RSC_NOTIF reached every RX queue (`iwl_mld_handle_rsc_notif`).
        let mut rsc = Vec::new();
        if api.rsc_notif {
            hw.notifications.retain(|packet| {
                if packet.header.group_id != mld_d3::DATA_PATH_GROUP
                    || packet.header.cmd != mld_d3::RSC_NOTIF
                {
                    return true;
                }
                // Linux logs and ignores a malformed one.
                if let Ok(counters) = mld_d3::parse_rsc_notif(&packet.payload) {
                    rsc.push((usize::from(packet.receive_queue), counters));
                }
                false
            });
        }
        let report = d3::report(&status, packet);
        let rekeyed = handoff.rekey && status.gtk_rekeys != 0;
        // mld treats a GTK rekey failure as a disconnection
        // (iwl_mld_process_wowlan_status); mvm keeps the association.
        let disconnected =
            api.op == OpMode::Mld && status.reasons & d3::reason::GTK_REKEY_FAILURE != 0;
        let keep = !reset
            && !disconnected
            && d3::keeps_connection(&status, handoff.rekey)
            && status.station_id == 0
            && self.wowlan_restore(hw, api, &status, &rsc, handoff).is_ok()
            && (!rekeyed || self.wowlan_adopt(hw, api, &status, &rsc).await.is_ok())
            && (!rekeyed
                || crate::future_heap::build(|| self.wowlan_mlo_rekey(hw, &status.mlo_gtks))
                    .await
                    .is_ok());
        // iwl_mld_wowlan_resume: EMLSR unblocked when the connection is kept.
        if keep {
            self.wowlan_unblock_emlsr();
        }
        Ok(Resumed {
            report,
            keep,
            rekey_replay: (keep && rekeyed).then_some(status.replay_counter),
        })
    }

    /// `iwl_trans_d3_resume` then the D3 notifications within
    /// `IWL_MVM_D3_NOTIF_TIMEOUT`: WOWLAN_INFO, the wake packet when a
    /// packet reason is set, and D3_END. AX210 and later resume through the
    /// transport doorbell and never send D0I3_END_CMD.
    async fn wowlan_notifications(
        hw: &mut Hardware,
        api: &Api,
    ) -> Result<(WakeStatus, Vec<u8>, bool), &'static str> {
        if !hw.is_in_d3() {
            return Err("Gen3 WoWLAN resume without D3");
        }
        hw.d3_resume().await?;
        let deadline = narf_time::Deadline::after_ms(NOTIF_TIMEOUT_MS);
        let remaining =
            || (narf_time::wall::cycles_to_ns(deadline.remaining_cycles()) / 1_000_000).max(1);
        let info = hw
            .wait_notification(
                d3::PROT_OFFLOAD_GROUP,
                d3::WOWLAN_INFO_NOTIFICATION,
                remaining(),
            )
            .await?;
        let status = mld_d3::parse_info(api.info, &info.payload)?;
        let packet = if status.reasons & d3::reason::HAS_WAKE_PACKET != 0 {
            let packet = hw
                .wait_notification(
                    d3::PROT_OFFLOAD_GROUP,
                    d3::WOWLAN_WAKE_PKT_NOTIFICATION,
                    remaining(),
                )
                .await?;
            d3::parse_wake_packet(&packet.payload).unwrap_or_default()
        } else {
            Vec::new()
        };
        let end = hw
            .wait_notification(d3::PROT_OFFLOAD_GROUP, d3::D3_END_NOTIFICATION, remaining())
            .await?;
        Ok((status, packet, d3::parse_d3_end(&end.payload)?))
    }

    /// Raise one RX queue's floors to firmware's counters (never lower).
    fn wowlan_raise(&mut self, queue: usize, rsc: &mld_d3::Rsc) -> Result<(), &'static str> {
        let (ptk, gtks) = rsc;
        if ptk
            .iter()
            .chain(gtks.iter().flat_map(|(_, pns)| pns))
            .any(|pn| pn >> 48 != 0)
        {
            return Err("Gen3 WoWLAN reported PN invalid");
        }
        let pairwise = self.pairwise_key.is_some();
        let replay = match queue {
            0 => &mut self.replay,
            _ => {
                &mut self
                    .extra_rx
                    .get_mut(queue - 1)
                    .ok_or("Gen3 WoWLAN counters for an unowned RX queue")?
                    .replay
            }
        };
        let raise = |floors: &mut [u64; 17], pns: &[u64; 8]| {
            for (floor, pn) in floors.iter_mut().zip(pns) {
                *floor = (*floor).max(*pn);
            }
            floors[16] = floors[16].max(pns[0]);
        };
        if pairwise {
            raise(&mut replay.pairwise, ptk);
        }
        for (id, pns) in gtks {
            let id = usize::from(*id);
            if replay.group_valid[id] {
                raise(&mut replay.group[id], pns);
            }
        }
        Ok(())
    }

    /// `RSC_NOTIF` outside the resume conversation (mld handles it
    /// whenever it arrives).
    pub(super) fn wowlan_rsc_notification(&mut self, packet: &super::super::runtime::Packet) {
        if packet.header.group_id != mld_d3::DATA_PATH_GROUP
            || packet.header.cmd != mld_d3::RSC_NOTIF
        {
            return;
        }
        if let Ok(rsc) = mld_d3::parse_rsc_notif(&packet.payload) {
            let _ = self.wowlan_raise(usize::from(packet.receive_queue), &rsc);
        }
    }

    /// `iwl_mvm_query_wakeup_reasons` + `iwl_mvm_d3_update_keys`, or
    /// `iwl_mld_process_wowlan_status` + `iwl_mld_resume_keys_iter`: the
    /// counters (mvm: WOWLAN_INFO for every queue; mld: RSC_NOTIF per
    /// queue), the TID 0 sequence number continued after firmware's last
    /// used value, and the offload queue advanced by the frames firmware
    /// sent (`iwl_trans_set_q_ptrs`, relative as in §3.80). A move beyond
    /// the TX ring is not representable and restarts.
    fn wowlan_restore(
        &mut self,
        hw: &mut Hardware,
        api: &Api,
        status: &WakeStatus,
        rsc: &[(usize, mld_d3::Rsc)],
        handoff: Handoff,
    ) -> Result<(), &'static str> {
        if !api.rsc_notif {
            let counters = (status.ptk_rx, status.gtk_rx.clone());
            for queue in 0..=self.extra_rx.len() {
                self.wowlan_raise(queue, &counters)?;
            }
        }
        for (queue, counters) in rsc {
            self.wowlan_raise(*queue, counters)?;
        }
        // "firmware stores last-used value, we store next value"
        let last = status.qos_seq[usize::from(mld_d3::OFFLOAD_TID)];
        let next = (last.wrapping_add(0x10) >> 4) & 0xfff;
        let frames = next.wrapping_sub(handoff.tid0_next) & 0xfff;
        if usize::from(frames) >= super::super::data_queue::DEPTH {
            return Err("Gen3 WoWLAN offload sequence outside the TX ring");
        }
        // One host counter serves every TID: continue after firmware's
        // frames, never backwards.
        let ahead = next.wrapping_sub(self.sequence & 0xfff) & 0xfff;
        if ahead < 0x800 {
            self.sequence = self.sequence.wrapping_add(ahead);
        }
        if frames != 0 {
            let queue = self.data_queues[OFFLOAD_AC].ok_or("Gen3 WoWLAN offload queue absent")?;
            hw.advance_queue_pointers(queue, frames)?;
            self.wowlan_tid0 = Some(next.wrapping_sub(1) & 0xfff);
        }
        // The connection monitor restarts (mac80211 resume).
        self.last_beacon = narf_time::now_cycles();
        Ok(())
    }

    /// `iwl_mvm_gtk_rekey` / `iwl_mld_add_all_rekeys` (`ieee80211_gtk_rekey_add`):
    /// each reported GTK/IGTK takes the cipher and length of the key at its
    /// index (else any key of its kind); identical material is skipped
    /// (-EALREADY); material already in the key history fails closed. The
    /// GTK's floors come from firmware's counters for its index (mvm:
    /// WOWLAN_INFO, required; mld: RSC_NOTIF of queue 0 when it arrived,
    /// else zero, as `iwl_mld_update_mcast_rx_seq` leaves it), the IGTK from
    /// its IPN. No SEC_KEY_CMD is sent: firmware installed the keys itself,
    /// and a later host rekey removes them through the ordinary key path.
    /// A BIGTK has no host owner here and fails closed, as do MLO link keys
    /// outside an MLD association (connection_mlo_wowlan.rs adopts them).
    async fn wowlan_adopt(
        &mut self,
        hw: &mut Hardware,
        api: &Api,
        status: &WakeStatus,
        rsc: &[(usize, mld_d3::Rsc)],
    ) -> Result<(), &'static str> {
        if status.new_bigtk || (status.mlo_keys != 0 && self.mld.is_none()) {
            return Err("Gen3 WoWLAN rekey of keys this station does not own");
        }
        let mut gtks: Vec<(usize, security::Key, u64, [u64; 8])> = Vec::new();
        for gtk in &status.gtks {
            let id = usize::from(gtk.id);
            let previous = self.group_keys[id]
                .as_ref()
                .or_else(|| self.group_keys.iter().flatten().next())
                .ok_or("Gen3 WoWLAN rekey without a previous GTK")?;
            let len = previous.material().len();
            let material = security::Key::new(previous.cipher(), &gtk.key[..len])
                .ok_or("Gen3 WoWLAN rekeyed GTK length differs")?;
            if self.group_keys[id] == Some(material) {
                continue;
            }
            let pns = if api.rsc_notif {
                rsc.iter()
                    .filter(|(queue, _)| *queue == 0)
                    .flat_map(|(_, (_, gtks))| gtks)
                    .find(|(key, _)| usize::from(*key) == id)
                    .map_or([0; 8], |(_, pns)| *pns)
            } else {
                status
                    .gtk_rx
                    .iter()
                    .find(|(key, _)| usize::from(*key) == id)
                    .map(|(_, pns)| *pns)
                    .ok_or("Gen3 WoWLAN rekeyed GTK without RX counters")?
            };
            let highest = pns.iter().copied().max().unwrap_or(0);
            if highest >> 48 != 0 {
                return Err("Gen3 WoWLAN rekeyed GTK PN invalid");
            }
            gtks.push((id, material, highest, pns));
        }
        let mut igtk_new = None;
        if let Some(igtk) = status.igtk.as_ref().filter(|igtk| igtk.len != 0) {
            if igtk.ipn >> 48 != 0 {
                return Err("Gen3 WoWLAN rekeyed IGTK IPN invalid");
            }
            let previous = self
                .mfp
                .find(igtk.id)
                .or(self.mfp.find(igtk.id ^ 1))
                .ok_or("Gen3 WoWLAN rekeyed IGTK without a previous IGTK")?;
            let len = previous.material().len();
            let material = security::Key::new(previous.cipher(), &igtk.key[..len])
                .ok_or("Gen3 WoWLAN rekeyed IGTK length differs")?;
            let same = self
                .mfp
                .find(igtk.id)
                .is_some_and(|old| old.material() == material.material());
            if !same {
                igtk_new = Some((material, igtk.id, igtk.ipn));
            }
        }
        let mut candidates = [None; 3];
        for (slot, (_, material, _, _)) in gtks.iter().enumerate() {
            candidates[slot] = Some(material);
        }
        if let Some((material, _, _)) = &igtk_new {
            candidates[2] = Some(material);
        }
        self.key_history.reserve(candidates)?;
        let changed = !gtks.is_empty() || igtk_new.is_some();
        if changed {
            self.receive_epoch = hw.close_receive_epoch()?;
            self.discard_reorder();
            self.actions.clear();
        }
        for (id, material, highest, pns) in gtks {
            if let Some(old) = &mut self.group_keys[id] {
                old.zeroize();
            }
            self.group_keys[id] = Some(material);
            let mut floors = [highest; 17];
            floors[..8].copy_from_slice(&pns);
            floors[16] = pns[0];
            for replay in core::iter::once(&mut self.replay)
                .chain(self.extra_rx.iter_mut().map(|rx| &mut rx.replay))
            {
                replay.group[id] = floors;
                replay.group_valid[id] = true;
                replay.reset_subframes();
            }
        }
        // The installed IGTK continues at firmware's IPN (raised only).
        if let Some(igtk) = &status.igtk {
            for key in [self.mfp.active.as_mut(), self.mfp.next.as_mut()]
                .into_iter()
                .flatten()
                .filter(|key| key.key_id == igtk.id)
            {
                key.rx_ipn = key.rx_ipn.max(igtk.ipn);
            }
        }
        if let Some((material, id, ipn)) = igtk_new {
            let key =
                narf_wireless::mfp::BipKey::new(material.cipher(), material.material(), id, ipn)
                    .map_err(|_| "Gen3 WoWLAN rekeyed IGTK invalid")?;
            self.mfp.install_active(key);
            self.mfp_active = true;
        }
        if let Some(session) = self.security.as_mut() {
            session.advance_replay(status.replay_counter);
        }
        if changed {
            self.open_receive_epoch(hw).await?;
        }
        Ok(())
    }
}

#[cfg(any(test, feature = "kernel-test"))]
type ModelWowlanView = (u64, Option<(Vec<u8>, u64)>, u16);

#[cfg(any(test, feature = "kernel-test"))]
impl Connection {
    /// Fixture view: host PTK floor of `queue`/`tid`, GTK `id` material and
    /// floor, and the shared TX sequence counter.
    pub(in crate::iwlwifi) fn model_wowlan_view(
        &self,
        queue: usize,
        tid: usize,
        id: usize,
    ) -> Option<ModelWowlanView> {
        let replay = if queue == 0 {
            &self.replay
        } else {
            &self.extra_rx.get(queue - 1)?.replay
        };
        let gtk = self.group_keys[id]
            .as_ref()
            .filter(|_| replay.group_valid[id])
            .map(|key| (key.material().to_vec(), replay.group[id][tid]));
        Some((replay.pairwise[tid], gtk, self.sequence))
    }
}
