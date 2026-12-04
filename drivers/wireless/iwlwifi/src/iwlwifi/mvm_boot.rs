// SPDX-License-Identifier: GPL-2.0-only OR BSD-3-Clause
// SPDX-FileCopyrightText: NARF contributors

// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.
//! Retained API77 MVM boot owner. This stage does not publish a station.
//! The native transport owns context-v1/RFH/TFH; this owner keeps it through
//! ALIVE, unified NVM initialization and mandatory awake-runtime defaults.
use super::{gen2_profile::Profile, runtime::Hardware, station_api::Nvm};
use alloc::boxed::Box;
use alloc::vec::Vec;
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Phase {
    New,
    Starting,
    Configured,
    PreparingAp,
    ApActive,
    PreparingMonitor,
    MonitorActive,
    PreparingIbss,
    IbssActive,
    Scanning,
    ReadingSharedMemory,
    PreparingChannel,
    ChannelPrepared,
    ReleasingChannel,
    PreparingPeer,
    PeerPrepared,
    PreparingManagementQueue,
    ManagementQueuePrepared,
    PreparingTransmitPower,
    TransmitPowerPrepared,
    ActivatingLink,
    LinkActive,
    Authenticating,
    Associating,
    Associated,
    PreparingData,
    DataPrepared,
    TransmittingData,
    SecuringData,
    ClosingData,
    ClearingAssociation,
    DeactivatingLink,
    RemovingManagementQueue,
    RemovingPeer,
    Failed,
}
pub struct Owner {
    // Boxed: the transport is several KiB of retained state, and holding
    // it by value makes `Owner::new`'s frame (and every `Owner` by value)
    // exceed the 8 KiB stack-frame budget.
    hardware: Box<Hardware>,
    firmware: Vec<u8>,
    profile: Profile,
    phase: Phase,
    mac: Option<[u8; 6]>,
    nvm: Option<Nvm>,
    beacons: Vec<super::connection::Beacon>,
    scan: scan::ScanContext,
    channel: channel::ChannelContext,
    peer: Option<peer::ApPeer>,
    management_queue: Option<queue::ManagementQueue>,
    power: power::Context,
    security: rsna::Context,
}
impl core::fmt::Debug for Owner {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("MvmBootOwner")
            .field("phase", &self.phase)
            .finish_non_exhaustive()
    }
}
impl Owner {
    /// `iwl_mvm_mei_host_associated`'s suites: the pairwise and AKM suite
    /// types of the plan that associated (0/0 open); `None` for an
    /// external supplicant, whose AKM this owner does not negotiate.
    #[cfg(feature = "builtin")]
    pub(in crate::iwlwifi) fn mei_suites(&self) -> Option<(u8, u8)> {
        use narf_wireless::association::SecurityMode;
        use narf_wireless::eapol::KeyMgmt;
        let plan = self.power.prepared.as_ref()?.mlme.plan.as_ref()?;
        match plan.security() {
            SecurityMode::Open => Some((0, 0)),
            SecurityMode::External { .. } => None,
            _ => {
                let akm = match plan.akm()? {
                    KeyMgmt::Psk => 2,
                    KeyMgmt::PskSha256 => 6,
                    KeyMgmt::Sae => 8,
                    KeyMgmt::SaeExtKey => 24,
                    #[allow(unreachable_patterns)]
                    _ => u8::MAX,
                };
                Some((plan.ciphers().pairwise, akm))
            }
        }
    }
    /// [`Self::new`] in a frame of its own, boxed: the several-KiB owner
    /// must not be returned by value into the async boot chain
    /// (build/frame-budget.txt).
    #[inline(never)]
    pub fn new_boxed(hardware: Box<Hardware>, firmware: &[u8]) -> Result<Box<Self>, &'static str> {
        Self::new(hardware, firmware).map(Box::new)
    }
    /// The transport arrives boxed: a by-value parameter and the returned
    /// `Owner` would otherwise both carry it on the stack.
    pub fn new(mut hardware: Box<Hardware>, firmware: &[u8]) -> Result<Self, &'static str> {
        let parsed = super::parse_ucode(firmware).map_err(|_| "invalid MVM firmware image")?;
        if super::gen2_profile::firmware_api(&parsed) != 77 || !hardware.matches_firmware(&parsed) {
            return Err("MVM boot image/API differs from retained transport");
        }
        // Do not discover ABI incompatibility only after publishing DMA.
        for (group, command, version) in [
            (0xc, 0, 1),
            (0xc, 2, 1),
            (1, 0x98, 1),
            (1, 0x9b, 6),
            (2, 1, 2),
            (1, 0x77, 6),
            (1, 0xc, 5),
        ] {
            if hardware.version(group, command).map(|v| v.0) != Some(version) {
                return Err("unsupported MVM boot command API");
            }
        }
        if hardware.version(0, 1).map(|v| v.1) != Some(6)
            || hardware.version(0xc, 2).map(|v| v.1) != Some(4)
            || !parsed.api.has_capability(37)
            || !parsed.api.has_capability(2)
        {
            return Err("MVM API77 NVM/SoC/scan capability missing");
        }
        let profile = hardware.gen2_profile()?;
        Ok(Self {
            hardware,
            firmware: firmware.to_vec(),
            profile,
            phase: Phase::New,
            mac: None,
            nvm: None,
            beacons: Vec::new(),
            scan: scan::ScanContext::new(&parsed.api),
            channel: channel::ChannelContext::new(&parsed.api),
            peer: None,
            management_queue: None,
            power: power::Context::new(&parsed.api),
            security: rsna::Context::new(&parsed.api),
        })
    }
    pub fn phase(&self) -> Phase {
        self.phase
    }
    pub fn identity(&self) -> Option<([u8; 6], &Nvm)> {
        Some((self.mac?, self.nvm.as_ref()?))
    }
    /// One attempt owns boot even when its waiting future is dropped. Neither a
    /// partial command ACK nor a cancelled init allows a second reset or startup.
    /// Dropping this owner invokes the transport's stop/fence/quarantine policy.
    pub async fn initialize(&mut self) -> Result<(), &'static str> {
        if self.phase != Phase::New {
            return Err("MVM boot already attempted");
        }
        self.phase = Phase::Starting;
        let result = self.initialize_inner().await;
        if result.is_err() {
            self.hardware.fail();
        }
        result
    }
    async fn initialize_inner(&mut self) -> Result<(), &'static str> {
        let parsed =
            super::parse_ucode(&self.firmware).map_err(|_| "invalid retained MVM firmware")?;
        let mac = self.hardware.start(&parsed).await?;
        self.configure(mac).await
    }
    async fn configure(&mut self, mac: [u8; 6]) -> Result<(), &'static str> {
        if self.phase != Phase::Starting || mac == [0; 6] || mac[0] & 1 != 0 {
            return Err("invalid MVM post-init owner/identity");
        }
        let packet = self.hardware.command(0xc, 2, &[0; 4]).await?;
        let nvm = Nvm::parse(4, &packet.payload)?;
        self.scan.nvm_lar = u32::from_le_bytes(packet.payload[20..24].try_into().unwrap()) != 0;
        let defaults = configuration(self.profile);
        // mvm/ops.c reads the BIOS tables before iwl_mvm_up publishes them.
        let power_flags = self.hardware.gen2_bios_acquire();
        self.hardware
            .command(1, 0x98, &nvm.tx_chains.to_le_bytes())
            .await?;
        crate::future_heap::build(|| self.hardware.send_bt_init_conf()).await?;
        self.hardware.command(2, 1, &defaults.soc).await?;
        // mvm/fw.c::iwl_mvm_lari_cfg follows SoC latency configuration.
        crate::future_heap::build(|| {
            self.hardware
                .gen2_bios_publish(super::runtime::Gen2Bios::Lari)
        })
        .await?;
        // Context-v1 owns fallback0. Additional physical RFH rings/RSS
        // require their exact reported v1 contracts and retained receipts.
        self.hardware.prepare_receive_queues().await?;
        // mvm/fw.c iwl_mvm_up: temperature thresholds (or the minimal TX
        // backoff) and cTDP START before device power (thermal.rs).
        crate::future_heap::build(|| self.hardware.thermal_boot()).await?;
        // mvm/power.c iwl_mvm_power_update_device (fw.c after INIT), with
        // ECKV's DEVICE_POWER_FLAGS_32K_CLK_VALID_MSK from the BIOS read.
        self.hardware
            .command(
                1,
                0x77,
                &super::ps::device_power(
                    super::ps::OpMode::Mvm,
                    super::ps::POWER_SCHEME,
                    false,
                    false,
                    6,
                    power_flags & (1 << 12) != 0,
                ),
            )
            .await?;
        // iwl_mvm_up: PPAG, SAR, geographic SAR, SGOM and TAS from BIOS.
        // The signed §3.11 qualification still governs transmit admission
        // and its later SET_CHAINS replaces this BIOS SAR table.
        crate::future_heap::build(|| {
            self.hardware
                .gen2_bios_publish(super::runtime::Gen2Bios::Power)
        })
        .await?;
        // DQA/LAR and the idle station MAC are owned by the scan preparation
        // transaction. SCAN_CFG is sent there after those prerequisites.
        self.power.nvm_permissions = Some(
            packet.payload[28..]
                .chunks_exact(4)
                .map(|bytes| u32::from_le_bytes(bytes.try_into().unwrap()))
                .collect(),
        );
        self.mac = Some(mac);
        if let Ok(parsed) = super::parse_ucode(&self.firmware) {
            self.hardware.retain_gen2_ap_adapter(&parsed.api, &nvm);
            self.hardware.retain_gen2_p2p_adapter(&parsed.api, &nvm);
        }
        self.nvm = Some(nvm);
        // Private RAM fixtures share one MAC and must not leak key history
        // into each other; native owners adopt their radio's ledger.
        #[cfg(any(test, feature = "kernel-test"))]
        let adopt = !super::runtime::model::is_model(&self.hardware);
        #[cfg(not(any(test, feature = "kernel-test")))]
        let adopt = true;
        if adopt {
            self.security.adopt_ledger(mac);
        }
        // iwl_mvm_mac_start after iwl_mvm_up: POST_INIT, PERIODIC.
        self.hardware.debug_post_init().await;
        self.phase = Phase::Configured;
        Ok(())
    }
}
struct Configuration {
    soc: [u8; 8],
}
fn configuration(profile: Profile) -> Configuration {
    let mut c = Configuration { soc: [0; 8] };
    let flags = if !profile.integrated {
        1
    } else {
        (if profile.xtal_latency_us == 12000 {
            2
        } else {
            0
        }) | match profile.ltr_delay_us {
            // fw/api/system.h SOC_FLAGS_LTR_APPLY_DELAY_{200,2500,1820}
            // in bits 2..3 (fw/init.c::iwl_set_soc_latency).
            200 => 4,
            2500 => 8,
            1820 => 12,
            _ => 0,
        }
    };
    super::boot_context::put32(&mut c.soc, 0, flags);
    super::boot_context::put32(&mut c.soc, 4, profile.xtal_latency_us);
    c
}
#[cfg(any(test, feature = "kernel-test"))]
#[path = "mvm_boot_tests.rs"]
mod tests;

#[path = "mvm_active_scan.rs"]
mod active_scan;
#[path = "mvm_net_detect.rs"]
mod net_detect;
#[path = "mvm_scheduled.rs"]
pub(super) mod scheduled;
#[path = "mvm_smem.rs"]
mod smem;
pub type SharedMemory = smem::SharedMemory;
#[path = "mvm_he.rs"]
mod he;
#[path = "mvm_scan.rs"]
mod scan;
#[path = "mvm_tx_amsdu.rs"]
mod tx_amsdu;

#[path = "mvm_channel.rs"]
mod channel;

#[path = "mvm_peer.rs"]
mod peer;

#[path = "mvm_queue.rs"]
mod queue;

#[path = "mvm_amsdu.rs"]
mod amsdu;
#[path = "mvm_ba.rs"]
mod ba;
#[path = "mvm_phy.rs"]
mod phy;
#[cfg(feature = "builtin")]
pub(super) use phy::local_ht;
#[cfg(feature = "builtin")]
pub(super) use phy::{local_ht_for, local_vht_for};
#[path = "mvm_ap_power.rs"]
mod ap_power;
#[path = "mvm_p2p_power.rs"]
mod p2p_power;
#[path = "mvm_power.rs"]
mod power;
pub(in crate::iwlwifi) type ApPower = ap_power::Fence;
pub(in crate::iwlwifi) type ApPowerPlan = ap_power::Plan;
pub(in crate::iwlwifi) type ApPreparedPower = power::Prepared;
pub(in crate::iwlwifi) type P2pPower = p2p_power::Fence;
pub(in crate::iwlwifi) type P2pPowerPlan = p2p_power::Plan;
#[cfg(feature = "builtin")]
#[path = "mvm_ap.rs"]
mod ap;
#[cfg(feature = "builtin")]
#[path = "mvm_p2p.rs"]
mod p2p;
#[cfg(feature = "builtin")]
pub(in crate::iwlwifi) type P2pPreparation = p2p::Preparation;
pub type PowerRequest = power::PowerRequest;
pub type PowerStatus = power::PowerStatus;
#[cfg(feature = "builtin")]
pub(super) use power::feature as feature_bits;
pub(super) use power::Emission as PowerEmission;
pub(in crate::iwlwifi) use power::TxPowerSource;

#[cfg(feature = "builtin")]
#[path = "mvm_ibss.rs"]
mod ibss;
#[path = "mvm_monitor.rs"]
pub(super) mod monitor;
#[cfg(feature = "builtin")]
#[path = "mvm_station_frames.rs"]
mod station_mgmt;
#[cfg(feature = "builtin")]
#[path = "mvm_tdls.rs"]
mod tdls_station;
#[cfg(feature = "builtin")]
#[path = "mvm_time_sync.rs"]
mod time_sync_station;

#[path = "mvm_link.rs"]
mod link;
pub type ActiveLinkStatus = link::ActiveLinkStatus;

#[path = "mvm_auth.rs"]
mod auth;
pub type AuthenticationStatus = auth::AuthenticationStatus;

#[path = "mvm_assoc.rs"]
mod assoc;
pub type AssociationStatus = assoc::AssociationStatus;
pub type AssociationSecurity = narf_wireless::association::SecurityMode;

#[path = "mvm_data.rs"]
mod data;
pub type LegacyDataStatus = data::LegacyDataStatus;
pub type LegacyReceive = data::LegacyReceive;
#[cfg(any(test, feature = "kernel-test"))]
pub(super) mod data_priority {
    pub(in crate::iwlwifi) use super::data::{admitted_priority, user_priority};
}

#[path = "mvm_pmf.rs"]
mod pmf;
#[path = "mvm_security.rs"]
mod rsna;
pub(super) type PowerFence = power::Fence;
pub(super) fn passive_channel(domain: &narf_wireless::reg::RegulatoryDomain, channel: u8) -> bool {
    scan::passive_permitted(domain, channel)
}
#[path = "mvm_csa.rs"]
mod csa_station;
#[cfg(feature = "builtin")]
#[path = "mvm_ftm.rs"]
mod ftm;
#[path = "mvm_mlme.rs"]
mod mlme;
#[path = "mvm_ps.rs"]
mod ps_station;
#[path = "mvm_station.rs"]
mod station;
#[path = "mvm_stats.rs"]
mod station_statistics;
#[path = "mvm_wowlan.rs"]
mod wowlan;
#[cfg(any(test, feature = "kernel-test"))]
pub(super) use rsna::tests::Device as SecurityModel;
pub(in crate::iwlwifi) use station::Credential;
#[cfg(feature = "builtin")]
pub(super) use wowlan::Resumed as WowlanResumed;

#[path = "mvm_rx_multi.rs"]
mod rx_multi;

#[cfg(feature = "builtin")]
#[path = "mvm_client_control.rs"]
mod client_control;
