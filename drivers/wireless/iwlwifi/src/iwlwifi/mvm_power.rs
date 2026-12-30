// SPDX-License-Identifier: GPL-2.0-only OR BSD-3-Clause
// SPDX-FileCopyrightText: NARF contributors

// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.
//! API77 v5 host TX-power preparation behind the inactive/disabled peer.
//! Linux mvm/{fw,mac80211}.c and fw/{regulatory.c,api/power.h}.
//!
//! By default this follows mvm ([`TxPowerSource::Linux`]): the firmware/NVM
//! calibration and the BIOS SAR/geo/PPAG/TAS tables published at boot
//! (§3.101) bound the radio, and each role's link power is the host
//! regulatory limit capped at the NVM default (`iwl_mvm_set_tx_power`). The
//! optional signed, identity-bound NIPW qualification ([`TxPowerSource::Signed`])
//! is required only with the `signed-tx-qualification` crate feature.
use super::super::{
    boot_context::{put16, put32},
    firmware_api::FirmwareApi,
};
use super::phy::Span;
use super::{Owner, Phase};
use crate::firmware_asset::Asset;
#[cfg(feature = "module")]
use crate::iwlwifi::module::kernel::*;
use alloc::{boxed::Box, format, string::String, sync::Arc, vec::Vec};
use core::sync::atomic::{AtomicBool, Ordering};
use narf_lib::tcb_arena::TcbArc;
use narf_wireless::reg::RegulatoryDomain;

const RECORD_LEN: usize = 64;
const REDUCE_TX_POWER: u8 = 0x9f;
/// mvm's NVM channel ceiling (iwl-config.h `IWL_DEFAULT_MAX_TX_POWER`,
/// 22 dBm) in the firmware's 1/8 dBm units.
const LINUX_MAX_EIGHTH_DBM: i16 = 22 * 8;
/// fw/api/power.h `IWL_DEV_MAX_TX_POWER`: no link restriction, which
/// `iwl_mvm_set_tx_power` sends when the link power equals the NVM ceiling.
const DEV_MAX_TX_POWER: i16 = 0x7fff;

/// Where Gen2 transmit power comes from (spec §3.11).
///
/// `Linux` is the default and mvm's model: no per-role or per-scan
/// SET_CHAINS/SET_DEVICE is sent, so the BIOS SAR table published at boot
/// stays in force, and SET_LINK carries the host regulatory limit capped at
/// 22 dBm. `Signed` is NARF's exact-platform qualification: its record's SAR
/// replaces the BIOS table for the role and its maximum/gain bound the link.
pub(in crate::iwlwifi) enum TxPowerSource {
    Linux,
    Signed(Asset, [u8; 32]),
}
impl TxPowerSource {
    /// Whether the production loaders require a signed qualification
    /// (crate feature `signed-tx-qualification`); otherwise they use Linux.
    pub(in crate::iwlwifi) const REQUIRED: bool = cfg!(feature = "signed-tx-qualification");
    /// A second handle for validation before publication.
    pub(in crate::iwlwifi) fn probe(&self) -> Self {
        match self {
            Self::Linux => Self::Linux,
            Self::Signed(source, binding) => Self::Signed(
                Asset {
                    bytes: source.bytes.clone(),
                    cap: source.cap,
                    signer: source.signer,
                    digest: source.digest,
                },
                *binding,
            ),
        }
    }
    /// The signed program's binding; `None` for Linux.
    pub(in crate::iwlwifi) fn binding(&self) -> Option<[u8; 32]> {
        match self {
            Self::Linux => None,
            Self::Signed(_, binding) => Some(*binding),
        }
    }
}

/// Distinct externally qualified emission programs. Profile2 includes the
/// legacy management/EAPOL program and HT20/SISO/MCS0..7/SGI20 with WMM BE.
/// A profile1 measurement never authorizes that additional emission set.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(in crate::iwlwifi) enum Emission {
    #[default]
    Legacy,
    Ht20,
    /// Firmware-managed TID0 aggregation and recipient autonomous Block Ack.
    Ht20Ba,
    /// The tag3 program plus negotiated nested recipient A-MSDU-in-A-MPDU.
    Ht20NestedBa,
    /// Generic feature program (tag5): the tag2 HT20/SISO/WMM base plus
    /// exactly the [`feature`] bits it names. Each distinct bit set is its
    /// own externally qualified program, bound by name, binding domain and
    /// record bytes 62..64; one set never authorizes another.
    Features(u16),
    /// Firmware probe requests before a station/PHY exists. The exact
    /// requested scan-channel list is additionally included in the binding.
    ActiveScan,
    /// Ordinary legacy20 AP: autonomous beacons/TIM, two internal stations,
    /// up to8 external clients, four ACs and separately admitted SME/key TX.
    /// An existing station/active-scan program never qualifies this role.
    ApLegacy,
    /// Separate DEVICE discovery/negotiation: MAC1/PHY1/BCAST/TID16 and
    /// finite SESSION1, legacy20/no-CCK management, global SAR/device limit.
    P2pDevice,
    /// Separate GO9 legacy20 OFDM program: current P2P DeviceID, physical
    /// MAC/channel, autonomous beacon/TIM and native NoA/probe projection.
    /// Ordinary tag7 AP and tag8 DEVICE qualifications cannot substitute.
    P2pGo,
    P2pClient,
    /// NL80211_IFTYPE_MONITOR frame injection on the sniffer station's TID-8
    /// queue (mvm/tx.c `iwl_mvm_tx_skb_non_sta`): host-rate legacy/HT/VHT
    /// frames on the monitor chandef, with the monitor MAC's link power.
    MonitorInject,
    /// NL80211_IFTYPE_ADHOC legacy20 IBSS (mvm/mld-mac.c
    /// `iwl_mvm_mld_mac_ctxt_cmd_ibss`): autonomous beacons without TIM,
    /// multicast and BSSID broadcast stations, up to eight peers on four
    /// ACs. No AP/GO/monitor program qualifies it, nor it them.
    Ibss,
}

/// Emitting-feature bits of a tag5 program.
pub(in crate::iwlwifi) mod feature {
    /// Firmware-managed TID0 TX BA pipeline and recipient BA (tag3 set).
    pub const BA: u16 = 1 << 0;
    /// Negotiated nested recipient A-MSDU-in-A-MPDU (tag4 set).
    pub const NESTED_BA: u16 = 1 << 1;
    /// Per-TID QoS data queues for all eight TIDs / four access categories.
    pub const QOS_TIDS: u16 = 1 << 2;
    /// HT TX LDPC coding toward an LDPC-capable peer
    /// (`IWL_TLC_MNG_CFG_FLAGS_LDPC_MSK`).
    pub const TX_LDPC: u16 = 1 << 3;
    /// HT TX STBC from two transmit chains toward a peer with Rx STBC
    /// (`IWL_TLC_MNG_CFG_FLAGS_STBC_MSK`, HT Tx STBC advertised).
    pub const TX_STBC: u16 = 1 << 4;
    /// HT 20/40MHz operation on the AP's secondary channel: a 40MHz PHY
    /// context, `STA_FLG_FAT_EN_40MHZ` and TLC `max_ch_width` 40MHz.
    pub const HT40: u16 = 1 << 5;
    /// Two spatial streams: HT MCS 8..15 in both directions,
    /// `STA_FLG_MIMO_EN_MIMO2` and the TLC NSS2 rate map on every valid TX
    /// chain.
    pub const NSS2: u16 = 1 << 6;
    /// VHT MCS 0..9 on an 80MHz 5GHz channel (requires `HT40`): an 80MHz
    /// PHY context, ADD_STA FAT_EN_80 and the TLC VHT mode and rate map.
    pub const VHT: u16 = 1 << 7;
    /// Contiguous 160MHz VHT (requires `VHT`): a 160MHz PHY context, TLC
    /// 160MHz width, SGI160 and the `IWL_TLC_MCS_PER_BW_160` map.
    pub const WIDTH_160: u16 = 1 << 8;
    /// Host-built plaintext A-MSDU under current firmware TLC/FIFO limits,
    /// with firmware key/PN ownership and TX_CMD_OFFLD_AMSDU.
    pub const TX_AMSDU: u16 = 1 << 9;
    /// Native HE MAC/link/station/TLC profile and HE-variant HT Control RX.
    pub const HE: u16 = 1 << 10;
    /// Every bit this driver can emit; other bits are refused.
    pub const KNOWN: u16 = BA
        | NESTED_BA
        | QOS_TIDS
        | TX_LDPC
        | TX_STBC
        | HT40
        | NSS2
        | VHT
        | WIDTH_160
        | TX_AMSDU
        | HE;
}

impl Emission {
    /// NIPW record byte 46.
    pub(in crate::iwlwifi) fn tag(self) -> u8 {
        match self {
            Emission::Legacy => 1,
            Emission::Ht20 => 2,
            Emission::Ht20Ba => 3,
            Emission::Ht20NestedBa => 4,
            Emission::Features(_) => 5,
            Emission::ActiveScan => 6,
            Emission::ApLegacy => 7,
            Emission::P2pDevice => 8,
            Emission::P2pGo => 9,
            Emission::P2pClient => 10,
            Emission::MonitorInject => 11,
            Emission::Ibss => 12,
        }
    }
    /// Feature bits granted by this program (tag3/4 imply their BA bits).
    pub(in crate::iwlwifi) fn features(self) -> u16 {
        match self {
            Emission::Legacy
            | Emission::Ht20
            | Emission::ActiveScan
            | Emission::ApLegacy
            | Emission::P2pDevice
            | Emission::P2pGo
            | Emission::P2pClient
            | Emission::MonitorInject
            | Emission::Ibss => 0,
            Emission::Ht20Ba => feature::BA,
            Emission::Ht20NestedBa => feature::BA | feature::NESTED_BA,
            Emission::Features(bits) => bits,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PowerRequest {
    pub name: String,
    pub binding: [u8; 32],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PowerStatus {
    pub channel: u8,
    pub conducted_eighth_dbm: i16,
    pub qualification_digest: [u8; 32],
}

pub(super) struct Context {
    reduced_v5: bool,
    pub(super) nvm_permissions: Option<Vec<u32>>,
    pub(super) prepared: Option<Prepared>,
    pub(super) phy: super::phy::Context,
    /// Opaque FIFO geometry returned by this firmware generation.
    pub(super) shared_memory: Option<super::SharedMemory>,
}
impl Context {
    pub(super) fn new(api: &FirmwareApi<'_>) -> Self {
        Self {
            reduced_v5: api.api_changes[1] & (1 << 13) != 0,
            nvm_permissions: None,
            prepared: None,
            phy: super::phy::Context::default(),
            shared_memory: None,
        }
    }
}

pub(in crate::iwlwifi) struct Prepared {
    pub(super) emission: Emission,
    client: Option<TcbArc<super::super::p2p_client::Native>>,
    /// The signed qualification; `None` for [`TxPowerSource::Linux`].
    source: Option<Asset>,
    /// The qualification's SET_CHAINS table; `None` keeps the BIOS SAR.
    sar: Option<[[u8; 5]; 2]>,
    maximum: i16,
    gain: i16,
    channel: u8,
    /// The occupied span of a granted 40/80MHz operation; every power
    /// decision then covers each of its subchannels.
    span: Option<Span>,
    applied: Option<i16>,
    pub(super) active_link: Option<super::link::ActiveLinkStatus>,
    pub(super) mlme: super::assoc::Context,
    pub(super) stop: Option<Arc<AtomicBool>>,
}

/// Host power for the primary channel, or for a wide span: the lower of
/// every 20MHz subchannel and of the rules covering the whole interval,
/// each of which must permit initiation, with bandwidth judged by
/// the shared AUTO_BW span test (cfg80211 `reg_does_bw_fit`, #4073).
pub(super) fn span_power(domain: &RegulatoryDomain, channel: u8, span: Option<Span>) -> Option<i8> {
    use super::super::connection::host_channel_power;
    let mut power = host_channel_power(domain, channel, true)?;
    let Some(span) = span else {
        return Some(power);
    };
    let channels = span.channels()?;
    if !channels.contains(&channel) {
        return None;
    }
    for sub in channels {
        power = power.min(host_channel_power(domain, sub, true)?);
    }
    let base = if channel <= 14 { 2407 } else { 5000 };
    let center = base + 5 * u32::from(span.center);
    let (low, high) = (center - span.mhz() / 2, center + span.mhz() / 2);
    // AUTO_BW span admission (#4073): shared span test instead of the
    // single-rule fit; NO_IR remains judged per overlapping rule.
    if !domain.allows_bandwidth(low, high, span.mhz()) {
        return None;
    }
    for rule in &domain.rules {
        if rule.freq_end_mhz <= low || rule.freq_start_mhz >= high {
            continue;
        }
        if rule.freq_end_mhz <= rule.freq_start_mhz
            || rule.flags.contains(narf_wireless::reg::RegFlags::NO_IR)
        {
            return None;
        }
        power = power.min(rule.max_power_dbm);
    }
    Some(power)
}

impl Prepared {
    pub(super) fn bind_client(
        &mut self,
        client: Option<TcbArc<super::super::p2p_client::Native>>,
    ) -> Result<(), &'static str> {
        if (self.emission == Emission::P2pClient) != client.is_some() {
            return Err("MVM client/ordinary power purpose differs");
        }
        if let Some(client) = &client {
            client.current()?;
            if self.channel != client.plan.channel.number || self.span.is_some() {
                return Err("MVM client qualified native span differs");
            }
        }
        self.client = client;
        Ok(())
    }

    pub(in crate::iwlwifi) fn is_ap(&self) -> bool {
        self.emission == Emission::ApLegacy
    }
    pub(in crate::iwlwifi) fn is_go(&self) -> bool {
        self.emission == Emission::P2pGo
    }
    pub(super) fn ap_source(
        &self,
    ) -> (
        Option<narf_capabilities::Cap<narf_firmware::FirmwareBlob, narf_capabilities::Read>>,
        i16,
        i16,
    ) {
        (self.source.as_ref().map(|s| s.cap), self.maximum, self.gain)
    }
    /// The role's REDUCE_TX_POWER commands: the signed SET_CHAINS table, if
    /// any, then SET_LINK.
    pub(super) fn ap_commands(&self, planned: i16) -> (Option<[u8; 44]>, [u8; 44]) {
        (self.sar.map(chain_command), self.link_command(planned))
    }
    /// Whether the signed source, if any, is still current.
    fn source_current(&self) -> bool {
        self.source.as_ref().is_none_or(Asset::current)
    }
    /// SET_LINK for `power` (1/8 dBm). A Linux source sends
    /// `IWL_DEV_MAX_TX_POWER` at the 22 dBm NVM ceiling, as
    /// `iwl_mvm_set_tx_power` does.
    pub(super) fn link_command(&self, power: i16) -> [u8; 44] {
        if self.source.is_none() && power == LINUX_MAX_EIGHTH_DBM {
            link_command(DEV_MAX_TX_POWER)
        } else {
            link_command(power)
        }
    }
    pub(super) fn ap_acknowledge(&mut self, planned: i16) {
        self.applied = Some(planned);
    }
    /// Move the station's power owner to a channel-switch target
    /// (mvm_csa.rs); the caller programs and acknowledges its new SET_LINK.
    pub(super) fn rebind_channel(&mut self, channel: u8, span: Option<Span>) {
        self.channel = channel;
        self.span = span;
    }
    /// Bind the span of a granted HT40/VHT program.
    pub(super) fn bind_span(&mut self, span: Option<Span>) {
        self.span = span;
    }
    pub(super) fn host_ceiling(&self, domain: &RegulatoryDomain) -> Result<i16, &'static str> {
        self.host_ceiling_for(domain, self.channel, self.span)
    }
    /// [`Self::host_ceiling`] on `channel`/`span` (a channel-switch target).
    pub(super) fn host_ceiling_for(
        &self,
        domain: &RegulatoryDomain,
        channel: u8,
        span: Option<Span>,
    ) -> Result<i16, &'static str> {
        if self.emission == Emission::P2pClient {
            let client = self
                .client
                .as_ref()
                .ok_or("MVM client power lacks original native role")?;
            client.current()?;
            if !super::super::p2p_go::host_allows(domain, client.plan.channel) {
                return Err("MVM client current host NO_P2P prohibits role");
            }
        }
        if !self.source_current() || !domain.country_code.iter().all(u8::is_ascii_uppercase) {
            return Err("MVM platform power authority or host policy is no longer valid");
        }
        let power = span_power(domain, channel, span)
            .ok_or("MVM current host channel prohibits initial transmit-power preparation")?;
        let applied = (i16::from(power) * 8)
            .checked_sub(self.gain)
            .ok_or("MVM antenna power arithmetic overflow")?
            .min(self.maximum);
        if !(-1024..=1016).contains(&applied) {
            return Err("MVM current radiated ceiling is outside the supported power range");
        }
        Ok(applied)
    }

    /// A ready receipt is historical metadata. Every active command waiter
    /// must retain/check this actual source instance and its applied ceiling.
    pub(super) fn check_applied(&self, domain: &RegulatoryDomain) -> Result<(), &'static str> {
        let applied = self
            .applied
            .ok_or("MVM link power has no completed native receipt")?;
        if self.host_ceiling(domain)? < applied {
            return Err("MVM current host policy is below acknowledged link power");
        }
        Ok(())
    }
}

fn request(binding: [u8; 32], mac: [u8; 6], emission: Emission) -> PowerRequest {
    let features;
    let program = match emission {
        Emission::Legacy => "mvm-api77-power-v1",
        Emission::Ht20 => "mvm-api77-ht20-siso-wmm-power-v2",
        Emission::Ht20Ba => "mvm-api77-ht20-siso-wmm-ba-power-v3",
        Emission::Ht20NestedBa => "mvm-api77-ht20-siso-wmm-nested-ba-power-v4",
        Emission::ActiveScan => "mvm-api77-active-scan-power-v6",
        Emission::ApLegacy => "mvm-api77-legacy20-ap-power-v7",
        Emission::P2pDevice => "mvm-api77-p2p-device-power-v8",
        Emission::P2pGo => "mvm-api77-p2p-go-power-v9",
        Emission::P2pClient => "mvm-api77-p2p-client-power-v10",
        Emission::MonitorInject => "mvm-api77-monitor-inject-power-v11",
        Emission::Ibss => "mvm-api77-legacy20-ibss-power-v12",
        Emission::Features(bits) => {
            features = format!("mvm-api77-ht20-siso-wmm-features-{bits:04x}-power-v5");
            &features
        }
    };
    PowerRequest {
        name: format!(
            "iwlwifi/{}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}.bin",
            program, mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
        ),
        binding,
    }
}
fn bind_scan_program(base: [u8; 32], channels: &[u8]) -> PowerRequest {
    let mut hash = narf_crypto::sha256::Sha256::new();
    hash.update(b"NARF Intel MVM exact active-scan channel program v6");
    hash.update(&base);
    hash.update(&[channels.len() as u8]);
    hash.update(channels);
    let binding = hash.finalize();
    let digest: String = binding.iter().map(|b| format!("{b:02x}")).collect();
    PowerRequest {
        name: format!("iwlwifi/mvm-api77-active-scan-power-v6-{digest}.bin"),
        binding,
    }
}

pub(super) fn parse(
    source: Asset,
    binding: [u8; 32],
    mac: [u8; 6],
    channel: u8,
) -> Result<Prepared, &'static str> {
    parse_for(source, binding, mac, channel, Emission::Legacy)
}
pub(super) fn parse_for(
    source: Asset,
    binding: [u8; 32],
    mac: [u8; 6],
    channel: u8,
    emission: Emission,
) -> Result<Prepared, &'static str> {
    let values = validate_record(&source, binding, mac, emission)?;
    Ok(Prepared {
        emission,
        client: None,
        source: Some(source),
        sar: Some(values.sar),
        maximum: values.maximum,
        gain: values.gain,
        channel,
        span: None,
        applied: None,
        active_link: None,
        mlme: super::assoc::Context::default(),
        stop: None,
    })
}

/// mvm's power owner for `emission`: no signed record, the 22 dBm NVM
/// ceiling and no antenna-gain adjustment (mac80211 link txpower is
/// min(chan->max_power, regulatory)).
pub(super) fn linux_for(channel: u8, emission: Emission) -> Prepared {
    Prepared {
        emission,
        client: None,
        source: None,
        sar: None,
        maximum: LINUX_MAX_EIGHTH_DBM,
        gain: 0,
        channel,
        span: None,
        applied: None,
        active_link: None,
        mlme: super::assoc::Context::default(),
        stop: None,
    }
}
/// The power owner for `source`: Linux, or a validated signed record.
pub(super) fn prepare_for(
    source: TxPowerSource,
    mac: [u8; 6],
    channel: u8,
    emission: Emission,
) -> Result<Prepared, &'static str> {
    match source {
        TxPowerSource::Linux => Ok(linux_for(channel, emission)),
        TxPowerSource::Signed(source, binding) => {
            parse_for(source, binding, mac, channel, emission)
        }
    }
}

// Parsing produces a large MLME-capable owner. Keep its return place out
// of async orchestration frames and configure the retained allocation in place.
#[inline(never)]
pub(super) fn parse_retained(
    source: TxPowerSource,
    mac: [u8; 6],
    channel: u8,
    emission: Emission,
) -> Result<Box<Prepared>, &'static str> {
    prepare_for(source, mac, channel, emission).map(Box::new)
}

pub(super) struct Values {
    sar: [[u8; 5]; 2],
    maximum: i16,
    gain: i16,
}

/// Retained qualification and device-wide ceiling for one firmware scan.
/// A command/future is polled inside current capability invocation; neither
/// an earlier power receipt nor a copied policy can authorize later probes.
pub(super) struct ScanFence {
    /// The signed qualification's capability; `None` for a Linux source.
    cap: Option<narf_capabilities::Cap<narf_firmware::FirmwareBlob, narf_capabilities::Read>>,
    channels: Vec<u8>,
    active: Vec<bool>,
    maximum: i16,
    gain: i16,
    applied: i16,
}
impl ScanFence {
    fn ceiling(&self, domain: &RegulatoryDomain) -> Result<i16, &'static str> {
        if !domain.country_code.iter().all(u8::is_ascii_uppercase) {
            return Err("MVM active-scan current country unavailable");
        }
        let mut ceiling = self.maximum;
        for (&channel, &active) in self.channels.iter().zip(&self.active) {
            if !super::scan::passive_permitted(domain, channel) {
                return Err("MVM active-scan receive policy tightened");
            }
            if active {
                let host = super::super::connection::host_channel_power(domain, channel, true)
                    .ok_or("MVM active-scan probe policy tightened")?;
                ceiling = ceiling.min(i16::from(host) * 8 - self.gain);
            }
        }
        if !(-1024..=1016).contains(&ceiling) {
            return Err("MVM active-scan power ceiling out of range");
        }
        Ok(ceiling)
    }
    pub(super) fn invoke<T>(
        &self,
        domain: &RegulatoryDomain,
        operation: impl FnOnce() -> Result<T, &'static str>,
    ) -> Result<T, &'static str> {
        use narf_capabilities::{Cap, CapError, CapOp, Read};
        let Some(cap) = self.cap else {
            // Linux source: no signed capability; the host checks still apply.
            if self.ceiling(domain)? < self.applied {
                return Err("MVM active-scan ceiling tightened below applied power");
            }
            return operation();
        };
        struct Live<'a, F> {
            fence: &'a ScanFence,
            domain: &'a RegulatoryDomain,
            operation: F,
        }
        impl<T, F: FnOnce() -> Result<T, &'static str>> CapOp<narf_firmware::FirmwareBlob, Read>
            for Live<'_, F>
        {
            type Output = Result<T, &'static str>;
            fn execute(
                self,
                _: &Cap<narf_firmware::FirmwareBlob, Read>,
            ) -> Result<Self::Output, CapError> {
                Ok((|| {
                    if self.fence.ceiling(self.domain)? < self.fence.applied {
                        return Err("MVM active-scan ceiling tightened below applied power");
                    }
                    (self.operation)()
                })())
            }
        }
        cap.invoke(Live {
            fence: self,
            domain,
            operation,
        })
        .map_err(|_| "MVM active-scan qualification revoked")?
    }
    /// The signed program's pre-scan SET_DEVICE limit. Linux sends no
    /// REDUCE_TX_POWER before a scan, so a Linux source has none.
    pub(super) fn device_command(&self) -> Option<[u8; 44]> {
        self.cap?;
        let mut body = [0; 44];
        put32(&mut body, 0, 1); // IWL_TX_POWER_MODE_SET_DEVICE, no PHY/link.
        body[8..10].copy_from_slice(&self.applied.to_le_bytes());
        Some(body)
    }
}
impl Prepared {
    pub(super) fn scan_fence(
        &self,
        channels: &[u8],
        active: &[bool],
        domain: &RegulatoryDomain,
    ) -> Result<ScanFence, &'static str> {
        if self.emission != Emission::ActiveScan
            || channels.len() != active.len()
            || !active.iter().any(|active| *active)
        {
            return Err("MVM active-scan has no qualified probe channel");
        }
        let mut fence = ScanFence {
            cap: self.source.as_ref().map(|s| s.cap),
            channels: channels.to_vec(),
            active: active.to_vec(),
            maximum: self.maximum,
            gain: self.gain,
            applied: -1024,
        };
        fence.applied = fence.ceiling(domain)?;
        fence.invoke(domain, || Ok(()))?;
        Ok(fence)
    }
    /// The signed program's SET_CHAINS table; none keeps the BIOS SAR.
    pub(super) fn scan_chain_command(&self) -> Option<[u8; 44]> {
        self.sar.map(chain_command)
    }
}
pub(super) fn validate_record(
    source: &Asset,
    binding: [u8; 32],
    mac: [u8; 6],
    emission: Emission,
) -> Result<Values, &'static str> {
    let bytes = &source.bytes;
    if let Emission::Features(bits) = emission {
        if bits == 0
            || bits & !feature::KNOWN != 0
            || bits & feature::NESTED_BA != 0 && bits & feature::BA == 0
            || bits & feature::VHT != 0 && bits & feature::HT40 == 0
            || bits & feature::WIDTH_160 != 0 && bits & feature::VHT == 0
        {
            return Err("MVM feature program names an unsupported emission set");
        }
    }
    if !source.current() || source.signer.is_none() {
        return Err("MVM platform power qualification is unsigned or revoked");
    }
    if bytes.len() != RECORD_LEN
        || bytes[..4] != *b"NIPW"
        || bytes[4..8] != [1, 0, RECORD_LEN as u8, 0]
        || bytes[8..40] != binding
        || bytes[40..46] != mac
        || bytes[46..48] != [emission.tag(), 0]
        || bytes[62..64]
            != match emission {
                Emission::Features(bits) => bits.to_le_bytes(),
                _ => [0; 2],
            }
    {
        return Err("MVM platform power qualification format or identity mismatch");
    }
    let maximum = i16::from_le_bytes(bytes[58..60].try_into().unwrap());
    let gain = i16::from_le_bytes(bytes[60..62].try_into().unwrap());
    if !(-1024..=1016).contains(&maximum) || !(0..=512).contains(&gain) {
        return Err("MVM platform power qualification contains unsupported limits");
    }
    let sar = [
        bytes[48..53].try_into().unwrap(),
        bytes[53..58].try_into().unwrap(),
    ];
    Ok(Values { sar, maximum, gain })
}

/// Current-operation publication contract copied only from an acknowledged
/// native power owner. It retains the actual signed source, not a ready bit.
#[derive(Clone)]
pub(in crate::iwlwifi) struct Fence {
    client: Option<TcbArc<super::super::p2p_client::Native>>,
    /// The signed qualification's capability; `None` for a Linux source.
    cap: Option<narf_capabilities::Cap<narf_firmware::FirmwareBlob, narf_capabilities::Read>>,
    maximum: i16,
    gain: i16,
    channel: u8,
    span: Option<Span>,
    applied: i16,
    stop: Option<Arc<AtomicBool>>,
}
impl Fence {
    pub(in crate::iwlwifi) fn radiated_dbm(&self) -> Result<i8, &'static str> {
        i8::try_from(
            (self.applied + self.gain).div_euclid(8)
                + i16::from((self.applied + self.gain).rem_euclid(8) != 0),
        )
        .map_err(|_| "MVM actual radiated bound exceeds supported range")
    }
    /// The current host checks every publication repeats.
    fn check(&self, domain: &RegulatoryDomain) -> Result<(), &'static str> {
        if let Some(client) = &self.client {
            client.current()?;
            if !super::super::p2p_go::host_allows(domain, client.plan.channel) {
                return Err("MVM client current NO_P2P publication prohibited");
            }
        }
        if self
            .stop
            .as_ref()
            .is_some_and(|s| s.load(Ordering::Acquire))
            || !domain.country_code.iter().all(u8::is_ascii_uppercase)
        {
            return Err("MVM current station publication is closed");
        }
        let power = span_power(domain, self.channel, self.span)
            .ok_or("MVM current publication channel prohibited")?;
        let ceiling = (i16::from(power) * 8)
            .checked_sub(self.gain)
            .ok_or("MVM current publication power overflow")?
            .min(self.maximum);
        if ceiling < self.applied {
            return Err("MVM current publication ceiling tightened");
        }
        Ok(())
    }
    pub(in crate::iwlwifi) fn invoke<T>(
        &self,
        domain: &RegulatoryDomain,
        operation: impl FnOnce() -> Result<T, &'static str>,
    ) -> Result<T, &'static str> {
        use narf_capabilities::{Cap, CapError, CapOp, Read};
        let Some(cap) = self.cap else {
            // Linux source: no signed capability; the host checks still apply.
            self.check(domain)?;
            return operation();
        };
        struct Live<'a, F> {
            fence: &'a Fence,
            domain: &'a RegulatoryDomain,
            operation: F,
        }
        impl<T, F: FnOnce() -> Result<T, &'static str>> CapOp<narf_firmware::FirmwareBlob, Read>
            for Live<'_, F>
        {
            type Output = Result<T, &'static str>;
            fn execute(
                self,
                _: &Cap<narf_firmware::FirmwareBlob, Read>,
            ) -> Result<Self::Output, CapError> {
                Ok(self
                    .fence
                    .check(self.domain)
                    .and_then(|()| (self.operation)()))
            }
        }
        cap.invoke(Live {
            fence: self,
            domain,
            operation,
        })
        .map_err(|_| "MVM publication power source revoked")?
    }
}
impl Prepared {
    pub(super) fn fence(&self) -> Result<Fence, &'static str> {
        Ok(Fence {
            client: self.client.clone(),
            cap: self.source.as_ref().map(|s| s.cap),
            maximum: self.maximum,
            gain: self.gain,
            channel: self.channel,
            span: self.span,
            applied: self.applied.ok_or("MVM power not acknowledged")?,
            stop: self.stop.clone(),
        })
    }
}

/// Fixed legacy v5 prefix, not the Gen3 v10/v11 structure. Linux computes
/// sizeof(common)+sizeof(per_band)+sizeof(v5), and RAW WRDS values are eighth-dBm.
fn chain_command(sar: [[u8; 5]; 2]) -> [u8; 44] {
    let mut body = [0; 44];
    put32(&mut body, 0, 2); // IWL_TX_POWER_MODE_SET_CHAINS
    for (index, limit) in sar.into_iter().flatten().enumerate() {
        put16(&mut body, 16 + index * 2, u16::from(limit));
    }
    body
}
fn link_command(power: i16) -> [u8; 44] {
    let mut body = [0; 44];
    // SET_LINK, MAC0 on pre-v9 firmware; remaining mode-specific fields zero.
    body[8..10].copy_from_slice(&power.to_le_bytes());
    body
}

fn platform_digest() -> Result<[u8; 32], &'static str> {
    use narf_firmware_smbios::{SmbiosBaseboard, SmbiosBios, SmbiosSystem};
    let mut systems = [SmbiosSystem::ZERO; 2];
    let mut boards = [SmbiosBaseboard::ZERO; 2];
    let mut bios = [SmbiosBios::ZERO; 2];
    if !narf_firmware_smbios::is_known()
        || narf_firmware_smbios::copy_system(&mut systems) != 1
        || narf_firmware_smbios::copy_baseboard(&mut boards) != 1
        || narf_firmware_smbios::copy_bios(&mut bios) != 1
    {
        return Err("MVM platform power requires unambiguous SMBIOS system/board/BIOS identity");
    }
    let system = systems[0];
    let board = boards[0];
    let bios = bios[0];
    if system.uuid == [0; 16]
        || system.uuid == [255; 16]
        || system.manufacturer[0] == 0
        || system.product_name[0] == 0
        || board.manufacturer[0] == 0
        || board.product[0] == 0
        || bios.vendor[0] == 0
        || bios.version[0] == 0
    {
        return Err("MVM platform power identity is incomplete");
    }
    let mut hash = narf_crypto::sha256::Sha256::new();
    hash.update(b"NARF Intel MVM platform identity v1");
    for value in [
        &system.manufacturer[..],
        &system.product_name,
        &system.version,
        &system.serial_number,
        &system.uuid,
        &board.manufacturer,
        &board.product,
        &board.version,
        &board.serial,
        &bios.vendor,
        &bios.version,
        &bios.release_date,
    ] {
        hash.update(value);
    }
    Ok(hash.finalize())
}

impl Owner {
    /// Exact physical/firmware/platform binding requested from the image
    /// builder. Identification grants no calibration or transmit authority.
    pub fn transmit_power_request(&mut self) -> Result<PowerRequest, &'static str> {
        self.transmit_power_request_for(Emission::Legacy)
    }
    pub(in crate::iwlwifi) fn transmit_power_request_for(
        &mut self,
        emission: Emission,
    ) -> Result<PowerRequest, &'static str> {
        let mac = self.mac.ok_or("MVM power identity is not initialized")?;
        let nvm = self
            .nvm
            .as_ref()
            .ok_or("MVM power NVM is not initialized")?;
        if self.hardware.is_failed() {
            return Err("MVM power transport failed");
        }
        let (profile, facts) = self.hardware.gen2_power_facts()?;
        if profile != self.profile {
            return Err("MVM power hardware profile changed");
        }
        let mut image = narf_crypto::sha256::Sha256::new();
        image.update(&self.firmware);
        let mut hash = narf_crypto::sha256::Sha256::new();
        hash.update(match emission {
            Emission::Legacy => &b"NARF Intel MVM API77 qualified static legacy20 power v1"[..],
            Emission::Ht20 => {
                &b"NARF Intel MVM API77 qualified static HT20 SISO MCS0-7 SGI20 WMM-BE power v2"[..]
            }
            Emission::Ht20Ba => {
                &b"NARF Intel MVM API77 qualified HT20 SISO MCS0-7 SGI20 WMM-BE TID0 TX-BA pipeline8 RX-BA32 control power v3"[..]
            }
            Emission::Ht20NestedBa => {
                &b"NARF Intel MVM API77 qualified HT20 SISO MCS0-7 SGI20 WMM-BE TID0 TX-BA pipeline8 RX-BA32 nested-AMSDU3839 control power v4"[..]
            }
            Emission::Features(_) => {
                &b"NARF Intel MVM API77 qualified HT20 SISO MCS0-7 SGI20 WMM feature program power v5"[..]
            }
            Emission::ActiveScan => {
                &b"NARF Intel MVM API77 qualified active-scan legacy probe rates24+5 raw26 SSIDs20 dwell30TU SET_CHAINS+SET_DEVICE power v6"[..]
            }
            Emission::ApLegacy => {
                &b"NARF Intel MVM API77 qualified legacy20 AP beacon-TIM two-internal eight-client four-AC SME-CCMP-PMF source-fenced program power v7"[..]
            }
            Emission::P2pDevice => {
                &b"NARF Intel MVM API77 qualified P2P DEVICE MAC1 PHY1 BCAST TID16 SESSION1 legacy20 OFDM6 management SET_CHAINS SET_DEVICE power v8"[..]
            }
            Emission::P2pGo => {
                &b"NARF Intel MVM API77 qualified P2P GO9 MAC0 PHY0 OFDM-only legacy20 beacon TIM eight-client four-AC SME host-GTK-CCMP IGTK-CMAC exact-PN native-NoA probe program power v9"[..]
            }
            Emission::P2pClient => {
                &b"NARF Intel MVM API77 qualified P2P CLIENT8 MAC0 STA7 PHY0 OFDM-only legacy20 protected RSNA peer-NoA CTWindow original-role source-bound public-P2P FRAME native-ACK program power v10-public1"[..]
            }
            Emission::MonitorInject => {
                &b"NARF Intel MVM API77 qualified monitor LISTENER MAC0 snif-station TID8 host-rate injection legacy/HT/VHT program power v11"[..]
            }
            Emission::Ibss => {
                &b"NARF Intel MVM API77 qualified legacy20 IBSS MAC0 beacon no-TIM mcast+BSSID-bcast eight-peer four-AC open program power v12"[..]
            }
        });
        if let Emission::Features(bits) = emission {
            hash.update(&bits.to_le_bytes());
        }
        hash.update(&facts);
        hash.update(&mac);
        hash.update(&nvm.tx_chains.to_le_bytes());
        hash.update(&nvm.rx_chains.to_le_bytes());
        hash.update(profile.prefix.as_bytes());
        hash.update(&image.finalize());
        hash.update(&platform_digest()?);
        Ok(request(hash.finalize(), mac, emission))
    }

    pub(in crate::iwlwifi) fn client_power_request_for_bss(
        &mut self,
        bssid: [u8; 6],
        ssid: &[u8],
        frequency: u32,
        elements: &[u8],
    ) -> Result<PowerRequest, &'static str> {
        let beacon = self
            .beacons
            .iter()
            .find(|b| {
                b.bssid == bssid
                    && b.ssid == ssid
                    && super::super::native_band::Channel {
                        band: b.band,
                        number: b.channel,
                    }
                    .frequency()
                        == frequency
            })
            .ok_or("MVM client qualification requires actual observed GO")?;
        let plan = super::super::p2p_client::Plan::new(
            self.mac.ok_or("MVM client physical MAC unavailable")?,
            beacon,
            elements,
        )?;
        self.client_power_request(&plan)
    }
    pub(in crate::iwlwifi) fn client_power_request(
        &mut self,
        plan: &super::super::p2p_client::Plan,
    ) -> Result<PowerRequest, &'static str> {
        if self.mac != Some(plan.own) || !self.ap_capable() {
            return Err("MVM client physical/native consumer absent");
        }
        let base = self.transmit_power_request_for(Emission::P2pClient)?;
        let mut hash = narf_crypto::sha256::Sha256::new();
        hash.update(b"NARF exact API77 P2P client8 station7 peer/device/request program v10");
        hash.update(&base.binding);
        hash.update(&plan.binding());
        Ok(request(hash.finalize(), plan.own, Emission::P2pClient))
    }

    /// Exact scan-emission qualification name and binding for the retained
    /// MAC, firmware, platform, chain facts and ordered channel list. This
    /// does not authorize association or reuse a station's power program.
    pub fn scan_power_request(&mut self, channels: &[u8]) -> Result<PowerRequest, &'static str> {
        if channels.is_empty()
            || channels.len() > 51
            || channels.iter().enumerate().any(|(i, ch)| {
                super::super::station_api::channel_index(*ch).is_none()
                    || channels[..i].contains(ch)
            })
        {
            return Err("invalid MVM active-scan qualification channels");
        }
        let base = self.transmit_power_request_for(Emission::ActiveScan)?;
        Ok(bind_scan_program(base.binding, channels))
    }

    pub(super) fn scan_power_api(&self) -> bool {
        self.power.reduced_v5 && self.hardware.version(1, REDUCE_TX_POWER) == Some((5, 0))
    }

    pub fn prepared_transmit_power(&self) -> Option<PowerStatus> {
        if !matches!(
            self.phase,
            Phase::TransmitPowerPrepared
                | Phase::LinkActive
                | Phase::Associated
                | Phase::DataPrepared
        ) || self.hardware.is_failed()
        {
            return None;
        }
        let prepared = self.power.prepared.as_ref()?;
        if !prepared.source_current() {
            return None;
        }
        Some(PowerStatus {
            channel: prepared.channel,
            conducted_eighth_dbm: prepared.applied?,
            // Zero for a Linux source: no qualification is in force.
            qualification_digest: prepared.source.as_ref().map_or([0; 32], |s| s.digest),
        })
    }

    /// Prepare the legacy station's link power. By default this is Linux's
    /// model; with `signed-tx-qualification` it loads the signed
    /// exact-platform qualification instead, which must then exist.
    pub async fn prepare_transmit_power(&mut self) -> Result<(), &'static str> {
        let source = if TxPowerSource::REQUIRED {
            let request = self.transmit_power_request()?;
            let authority = narf_firmware::trusted_loader_authority()
                .and_then(|cap| cap.derive().ok())
                .ok_or("MVM platform power firmware authority unavailable")?;
            let source = crate::firmware_asset::load(&authority, &request.name, RECORD_LEN, true)
                .map_err(|_| "MVM signed platform power qualification unavailable")?;
            TxPowerSource::Signed(source, request.binding)
        } else {
            TxPowerSource::Linux
        };
        self.prepare_power_using(source, || {
            crate::iwlwifi::reg_source::get_domain()
                .ok_or("MVM current host transmit policy unavailable")
        })
        .await
    }

    pub(super) async fn prepare_power_using(
        &mut self,
        source: TxPowerSource,
        mut policy: impl FnMut() -> Result<RegulatoryDomain, &'static str> + Send,
    ) -> Result<(), &'static str> {
        if self.phase != Phase::ManagementQueuePrepared
            || self.hardware.is_failed()
            || self.prepared_management_queue().is_none()
            || self.power.prepared.is_some()
        {
            return Err("MVM power preparation requires its unused native management queue");
        }
        if !self.power.reduced_v5 || self.hardware.version(1, REDUCE_TX_POWER) != Some((5, 0)) {
            return Err("unsupported MVM platform power command API");
        }
        let channel = self
            .channel
            .current
            .ok_or("MVM power requires retained inactive PHY")?;
        let nvm = self.nvm.as_ref().ok_or("MVM power NVM unavailable")?;
        if !nvm.channels.contains(&channel) || self.power.nvm_permissions.is_none() {
            return Err("MVM power channel lacks actual retained NVM permission");
        }
        let mut prepared = parse_retained(
            source,
            self.mac.ok_or("MVM power MAC unavailable")?,
            channel,
            self.power.phy.emission(),
        )?;
        prepared.bind_span(self.power.phy.span());
        prepared.bind_client(self.hardware.p2p_client_native())?;
        let domain = policy()?;
        if !domain.country_code.iter().all(u8::is_ascii_uppercase)
            || span_power(&domain, channel, self.power.phy.span()).is_none()
        {
            return Err("MVM platform power prohibited by current host policy");
        }
        self.power.prepared = Some(*prepared);
        self.phase = Phase::PreparingTransmitPower;
        let result = self.prepare_power_inner(&mut policy).await;
        match result {
            Ok(applied) => {
                self.power.prepared.as_mut().unwrap().applied = Some(applied);
                self.phase = Phase::TransmitPowerPrepared;
                Ok(())
            }
            Err(error) => {
                self.hardware.fail();
                self.phase = Phase::Failed;
                Err(error)
            }
        }
    }

    pub(super) fn current_power(&self, domain: &RegulatoryDomain) -> Result<i16, &'static str> {
        if self.power.phy.features & feature::HE != 0 && !self.scan_he_permitted() {
            return Err("MVM current MCC profile prohibits HE operation");
        }
        let prepared = self
            .power
            .prepared
            .as_ref()
            .ok_or("MVM power input was not retained")?;
        self.channel_power(domain, prepared.channel, prepared.span)
    }

    /// [`Self::current_power`] for `channel`/`span`: the firmware channel
    /// permissions and the host ceiling there (a channel-switch target).
    pub(super) fn channel_power(
        &self,
        domain: &RegulatoryDomain,
        channel: u8,
        span: Option<Span>,
    ) -> Result<i16, &'static str> {
        let prepared = self
            .power
            .prepared
            .as_ref()
            .ok_or("MVM power input was not retained")?;
        if !prepared.source_current() || !domain.country_code.iter().all(u8::is_ascii_uppercase) {
            return Err("MVM platform power authority or host policy is no longer valid");
        }
        let index = super::super::station_api::channel_index(channel)
            .ok_or("MVM power channel has no firmware index")?;
        let (permissions, ibss_required) = if let Some(current) = self.scan.permissions.as_ref() {
            (current, false)
        } else {
            (
                self.power
                    .nvm_permissions
                    .as_ref()
                    .ok_or("MVM current firmware transmit permission unavailable")?,
                true,
            )
        };
        let flags = *permissions
            .get(index)
            .ok_or("MVM current power channel absent from firmware")?;
        // iwl-nvm-parse.h: VALID, ACTIVE and 20MHz; a non-LAR NVM profile
        // additionally requires IBSS because Linux maps its absence to NO_IR.
        // This initial power stage has no DFS/beacon-hint relaxation.
        let required = 1 | (1 << 3) | (1 << 8) | if ibss_required { 1 << 1 } else { 0 };
        if flags & required != required || flags & (1 << 4) != 0 {
            return Err(
                "MVM current firmware channel prohibits initial transmit-power preparation",
            );
        }
        if let Some(span) = span {
            // NVM_CHANNEL_40MHZ (bit 9) / 80MHZ (bit 10) on every
            // subchannel, each with the same transmit permissions.
            let required = required | (1 << (8 + span.width));
            for sub in span.channels().ok_or("MVM current span is malformed")? {
                let wide = super::super::station_api::channel_index(sub)
                    .and_then(|index| permissions.get(index).copied())
                    .ok_or("MVM current span subchannel absent from firmware")?;
                if wide & required != required || wide & (1 << 4) != 0 {
                    return Err("MVM current firmware channel prohibits the wide span");
                }
            }
        }
        prepared.host_ceiling_for(domain, channel, span)
    }

    async fn prepare_power_inner(
        &mut self,
        policy: &mut (impl FnMut() -> Result<RegulatoryDomain, &'static str> + Send),
    ) -> Result<i16, &'static str> {
        // A prior successful scan grants no permanent country/channel right.
        if !self.power.prepared.as_ref().unwrap().source_current() {
            return Err("MVM platform power authority revoked before MCC query");
        }
        self.refresh_mcc().await?;
        self.current_power(&policy()?)?;
        // A signed program replaces the BIOS SAR for this role. Linux keeps
        // the boot-time BIOS table and sends only SET_LINK.
        if let Some(chains) = self.power.prepared.as_ref().unwrap().sar.map(chain_command) {
            let reply = self.hardware.command(1, REDUCE_TX_POWER, &chains).await?;
            if !reply.payload.is_empty() {
                return Err("invalid MVM SAR command receipt");
            }
        }
        // bss_conf.txpower: the user level bounds the link (mvm_txpower.rs).
        self.hardware.take_user_tx_power_pending();
        let applied = self.user_bounded_power(self.current_power(&policy()?)?);
        let link = self.power.prepared.as_ref().unwrap().link_command(applied);
        let reply = self.hardware.command(1, REDUCE_TX_POWER, &link).await?;
        if !reply.payload.is_empty() {
            return Err("invalid MVM link power command receipt");
        }
        if self.current_power(&policy()?)? < applied {
            return Err("MVM host power policy tightened during firmware programming");
        }
        Ok(applied)
    }

    /// Forget power admission while PHY/peer TX are still inactive. Firmware
    /// restrictions remain in place; this never sends a permissive reset. A
    /// later station attempt must earn fresh qualification/policy/receipts.
    pub fn release_transmit_power(&mut self) -> Result<(), &'static str> {
        if self.phase != Phase::TransmitPowerPrepared
            || self.hardware.is_failed()
            || self
                .power
                .prepared
                .as_ref()
                .is_some_and(|power| power.active_link.is_some())
        {
            return Err("MVM owner has no completed inactive transmit-power preparation");
        }
        self.power.prepared = None;
        self.power.phy = super::phy::Context::default();
        self.phase = Phase::ManagementQueuePrepared;
        Ok(())
    }
}

#[cfg(any(test, feature = "kernel-test"))]
#[path = "mvm_power_tests.rs"]
pub(super) mod tests;
#[path = "mvm_txpower.rs"]
mod user_power;
