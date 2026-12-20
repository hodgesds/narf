// SPDX-License-Identifier: GPL-2.0-only OR BSD-3-Clause
// SPDX-FileCopyrightText: NARF contributors

// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.
//! Retained MLD-API monitor MAC/link/PHY/station owner (Sc/Bz MLD and the
//! API89 mvm MLD-API consumer). Linux mld/mac80211.c
//! (`iwl_mld_mac80211_add_interface` → `iwl_mld_add_vif`,
//! `iwl_mld_assign_vif_chanctx` → link activation + `iwl_mld_add_mon_sta`)
//! and mvm/mld-mac80211.c (`iwl_mvm_mld_mac_ctxt_cmd_listener`,
//! `iwl_mvm_mld_add_snif_sta`). Teardown is the device's ordinary bounded
//! transport stop, as for the retained AP owner.
use super::{
    monitor_rx::{Capture, Decoder, Layout},
    monitor_wire::{self, Plan},
    runtime::Hardware,
    station_api,
};
#[cfg(feature = "module")]
use crate::iwlwifi::module::kernel::*;
use alloc::{collections::VecDeque, vec::Vec};
#[cfg(feature = "builtin")]
use core::sync::atomic::AtomicBool;
use core::sync::atomic::{AtomicU64, Ordering};
use narf_lib::sync::IrqSafeSpinLock;
#[cfg(feature = "builtin")]
use narf_wireless::monitor::Channel;

/// Netdev-side monitor state shared by the Gen2 and Gen3 netdevs: the
/// selected channel (`local->monitor_chanreq`) and the capture generation.
/// The module build keeps its own (`module/monitor.rs`): its capture token
/// is the KABI's, and injection reaches it through the KABI monitor-TX
/// hook into the same [`InjectQueue`] the built-in hook buffers into.
#[cfg(feature = "builtin")]
pub(super) struct Host {
    pub capable: bool,
    pub channel: IrqSafeSpinLock<Option<Channel>>,
    pub token: IrqSafeSpinLock<Option<narf_net::iface::MonitorRxToken>>,
    /// A native start failed for this administrative UP. Retry only after
    /// DOWN or a new channel selection, never in a pump loop.
    pub refused: AtomicBool,
    /// System suspend holds the listener down until resume.
    pub held: AtomicBool,
    /// Frames from the injection hook of the current capture generation,
    /// drained by the pump.
    pub inject_queue: InjectQueue,
    /// MU-MIMO air-sniffer groups (monitor_mu.rs).
    pub mu: IrqSafeSpinLock<super::monitor_mu::Follow>,
}

/// Injected frames buffered between the netdev hook and the pump (the
/// mac80211 TXQ depth is not modelled; a full buffer drops, NET_XMIT_DROP).
const INJECT_DEPTH: usize = 32;

/// The last injection cookie issued by any host: cookies are unique across
/// Gen2 and Gen3 netdevs, so a hook can find its device by cookie.
static INJECT_COOKIE: AtomicU64 = AtomicU64::new(0);

/// The injection buffer of one listener: frames the netdev hook (built in,
/// `narf_net::iface::enable_monitor_tx`; in `iwlwifi.ko`, the KABI
/// `narf_netif_monitor_enable_tx` callback) accepts for the current capture
/// generation, drained by the pump onto the monitor station queue. A
/// closed queue (no emission program, listener retired) refuses every
/// frame, so a hook that outlives its generation drops, never transmits.
pub(super) struct InjectQueue {
    frames: IrqSafeSpinLock<VecDeque<Vec<u8>>>,
    generation: AtomicU64,
}

impl InjectQueue {
    pub fn new() -> Self {
        Self {
            frames: IrqSafeSpinLock::new(VecDeque::new()),
            generation: AtomicU64::new(0),
        }
    }

    /// Open a new injection generation for a listener whose emission
    /// program is installed; returns the hook cookie.
    pub fn open(&self) -> Option<u64> {
        self.frames.lock().clear();
        let next = INJECT_COOKIE
            .fetch_add(1, Ordering::AcqRel)
            .checked_add(1)
            .filter(|&next| next != u64::MAX)?;
        self.generation.store(next, Ordering::Release);
        Some(next)
    }

    /// Retire the current injection generation and its buffered frames
    /// (cookie 0 is never accepted).
    pub fn close(&self) {
        self.generation.store(0, Ordering::Release);
        self.frames.lock().clear();
    }

    /// The netdev hook: buffer a radiotap frame for the current generation.
    pub fn inject(&self, cookie: u64, frame: &[u8]) -> Result<(), ()> {
        let mut queue = self.frames.lock();
        if cookie == 0
            || cookie != self.generation.load(Ordering::Acquire)
            || queue.len() >= INJECT_DEPTH
        {
            return Err(());
        }
        queue.push_back(frame.to_vec());
        Ok(())
    }

    /// Buffer a frame the KABI hook already bound to this capture
    /// generation; refused while the queue is closed.
    pub fn inject_current(&self, frame: &[u8]) -> Result<(), ()> {
        let cookie = self.generation.load(Ordering::Acquire);
        self.inject(cookie, frame)
    }

    pub fn next(&self) -> Option<Vec<u8>> {
        self.frames.lock().pop_front()
    }
}

#[cfg(feature = "builtin")]
impl Host {
    pub fn new(capable: bool) -> Self {
        Self {
            capable,
            channel: IrqSafeSpinLock::new(None),
            token: IrqSafeSpinLock::new(None),
            refused: AtomicBool::new(false),
            held: AtomicBool::new(false),
            inject_queue: InjectQueue::new(),
            mu: IrqSafeSpinLock::new(super::monitor_mu::Follow::default()),
        }
    }

    /// Open a new injection generation for a listener whose emission
    /// program is installed; returns the hook cookie.
    pub fn open_injection(&self) -> Option<u64> {
        self.inject_queue.open()
    }

    /// Retire the current injection generation and its buffered frames.
    pub fn close_injection(&self) {
        self.inject_queue.close()
    }

    /// The netdev hook: buffer a radiotap frame for the current generation.
    pub fn inject(&self, cookie: u64, frame: &[u8]) -> Result<(), ()> {
        self.inject_queue.inject(cookie, frame)
    }
}

/// The firmware command consumers this owner drives: MAC_CONFIG,
/// LINK_CONFIG and PHY_CONTEXT at the versions the retained AP/station
/// owners already speak, DQA queue allocation v3 and a rate format the
/// receive decoder understands.
pub(super) fn supported(hw: &Hardware) -> bool {
    let tuple: &[(u8, u8, u8)] = if hw.is_mvm89() {
        &[(3, 8, 2), (3, 9, 2), (1, 8, 4)]
    } else if hw.uses_mld_station_protocol() {
        &[(3, 8, 3), (3, 9, 8), (1, 8, 6)]
    } else {
        return false;
    };
    tuple
        .iter()
        .all(|&(group, command, version)| hw.command_version(group, command) == Some(version))
        && hw.command_version(5, 0x17) == Some(3)
        && super::sc_he::rates_version(hw).is_some()
}

/// The live listener. Its station queue (`mon_sta.queue_id`, Gen2
/// `snif_queue`) is retired with the transport.
pub(super) struct Session {
    pub capture: Capture,
    /// The monitor station's TID-8 queue.
    pub queue: u16,
    /// Present when the emission program for the monitor chandef is
    /// installed (`cfg80211_reg_can_beacon` and the firmware MCC).
    pub injector: Option<super::monitor_inject::Injector>,
}

impl Session {
    /// MAC (LISTENER) → link → PHY → link activation → monitor station →
    /// its queue, each with its firmware receipt. A failure leaves the
    /// caller's ordinary transport stop to retire partial contexts.
    #[cfg(feature = "builtin")]
    pub async fn start(
        hw: &mut Hardware,
        plan: Plan,
        own: [u8; 6],
        policy: &super::mld_policy::Source,
        tx_chains: u32,
    ) -> Result<Self, &'static str> {
        Self::start_listener(hw, plan, own, Some((policy, tx_chains))).await
    }

    /// [`Session::start`]; `injection` (the policy source and TX chains)
    /// absent leaves the listener receive-only: no emission program, no TX
    /// power command and no injector, as the built-in without permission.
    pub async fn start_listener(
        hw: &mut Hardware,
        plan: Plan,
        own: [u8; 6],
        injection: Option<(&super::mld_policy::Source, u32)>,
    ) -> Result<Self, &'static str> {
        if !supported(hw) {
            return Err("native monitor command consumer unsupported");
        }
        let rates = super::sc_he::rates_version(hw).ok_or("monitor rate format unknown")?;
        let mld = hw.uses_mld_station_protocol();
        let capture = Capture::new(
            if mld { Decoder::Mld } else { Decoder::Mvm },
            Layout::V3,
            rates,
            hw.band_in_rx_supported(),
        )
        .ok_or("monitor rate format unsupported")?
        .with_no_data_version(hw.version(5, 0xf5).map_or(0, |v| v.1));
        // A receive-only owner holds no emission program.
        hw.clear_rf_policy();
        hw.source_fence()?.invoke(|| Ok(()))?;
        hw.prepare_receive_queues().await?;
        let eht = mld && hw.eht_supported();
        // Replace the ordinary inactive default, never relabel a station.
        command(
            hw,
            3,
            9,
            &station_api::link(3, own, false, plan.primary.number, 0, 1),
        )
        .await?;
        command(hw, 3, 8, &station_api::mac(3, own, None)).await?;
        command(hw, 3, 8, &monitor_wire::mac(1, own, mld, eht)).await?;
        command(
            hw,
            3,
            9,
            &station_api::link_channel(1, own, false, plan.primary, 0, 1),
        )
        .await?;
        hw.ap_phy(&plan.phy(1)).await?;
        command(
            hw,
            3,
            9,
            &station_api::link_channel(2, own, true, plan.primary, 0, 1),
        )
        .await?;
        hw.ap_peer(&monitor_wire::station(0)).await?;
        let queue = hw.allocate_tx(0, monitor_wire::TID).await?;
        let injector = match injection {
            Some((policy, tx_chains)) => {
                if emission(hw, &plan, policy).await? {
                    Some(super::monitor_inject::Injector {
                        width_mhz: plan.width_mhz(),
                        two_ghz: plan.primary.band == super::native_band::Band::Two,
                        tx_chains,
                        rates_version: rates,
                    })
                } else {
                    None
                }
            }
            None => None,
        };
        hw.source_fence()?.invoke(|| Ok(()))?;
        Ok(Self {
            capture,
            queue,
            injector,
        })
    }
}

/// Publish buffered injected frames while the monitor queue has room.
/// A frame mac80211 would drop (radiotap, extent, rate width) or one the
/// emission program refuses is dropped; only a failed transport is an
/// error, which stops the listener.
pub(super) fn drain_injection(
    queue: &InjectQueue,
    hw: &mut Hardware,
    session: &Session,
) -> Result<(), &'static str> {
    let Some(injector) = session.injector else {
        return Ok(());
    };
    for _ in 0..16 {
        if !hw.transmit_space(session.queue)? {
            break;
        }
        let Some(frame) = queue.next() else {
            break;
        };
        if let Some((mpdu, header, rate)) = injector.prepare(&frame) {
            if hw
                .enqueue_injected(session.queue, &frame[mpdu], header, rate)
                .is_err()
                && hw.is_failed()
            {
                return Err("monitor injection transport failed");
            }
        }
    }
    Ok(())
}

/// Injection's emission program. mac80211 `ieee80211_monitor_start_xmit`
/// transmits only where `cfg80211_reg_can_beacon` holds for the monitor
/// chandef; NARF requires the same host ACTIVE/non-radar permission and
/// the firmware MCC ACTIVE/non-radar flags on every subchannel, then
/// installs an initiating (AP-class) program on the primary at the lowest
/// subchannel ceiling and programs that TX power, as the AP owner does.
/// `Ok(false)` leaves the listener receive-only.
async fn emission(
    hw: &mut Hardware,
    plan: &Plan,
    policy: &super::mld_policy::Source,
) -> Result<bool, &'static str> {
    if plan.primary.band == super::native_band::Band::Six {
        return Ok(false);
    }
    let Ok(domain) = policy.snapshot() else {
        return Ok(false);
    };
    let channels = plan.subchannels();
    if channels
        .iter()
        .any(|&c| super::connection::host_channel_power(&domain, c, true).is_none())
    {
        return Ok(false);
    }
    hw.install_rf_policy(super::mld_policy::Authority::Transaction(
        policy.transaction(&domain)?,
    ))?;
    let mcc =
        crate::future_heap::build(|| super::connection::regulatory_channels_in_domain(hw, &domain))
            .await?;
    let mut power = i8::MAX;
    for &channel in &channels {
        match super::connection::channel_power(&domain, channel, &mcc.channels, true) {
            Some(ceiling) => power = power.min(ceiling),
            None => {
                hw.clear_rf_policy();
                return Ok(false);
            }
        }
    }
    let primary = plan.primary.number;
    let program = super::mld_policy::Program::new(
        &domain,
        mcc,
        primary,
        0,
        primary,
        power,
        None,
        hw.rf_policy_validity()?,
    )?
    .with_ap()?;
    hw.install_rf_policy(super::mld_policy::Authority::Station(
        policy.bind(program.clone())?,
    ))?;
    hw.ensure_platform_power().await?;
    let body = station_api::tx_power(
        hw.command_version(1, 0x9f)
            .ok_or("monitor injection TX power ABI absent")?,
        program.power(),
    )?;
    command(hw, 1, 0x9f, &body).await?;
    Ok(true)
}

async fn command(hw: &mut Hardware, group: u8, id: u8, body: &[u8]) -> Result<(), &'static str> {
    let receipt = hw.command(group, id, body).await?;
    if !receipt.payload.is_empty() {
        return Err("monitor native context receipt payload unexpected");
    }
    Ok(())
}
