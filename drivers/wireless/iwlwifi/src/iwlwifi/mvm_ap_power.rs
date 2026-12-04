// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.

//! AP/GO/monitor transmit power: a planned ceiling is not an installed
//! receipt. Only the native REDUCE_TX_POWER transaction marks this power
//! owner ready. A Linux source sends SET_LINK alone (iwl_mvm_set_tx_power at
//! start_ap, or BSS_CHANGED_TXPOWER on a monitor/IBSS vif's chanctx); a
//! signed tag7/tag9/tag11/tag12 program also sends its SET_CHAINS table.
use super::power;
#[cfg(feature = "module")]
use crate::iwlwifi::module::kernel::*;
use alloc::{boxed::Box, sync::Arc};
use core::sync::atomic::{AtomicBool, Ordering};
use narf_wireless::reg::RegulatoryDomain;

pub(in crate::iwlwifi) struct Fence {
    emission: power::Emission,
    /// The signed program's capability; `None` for a Linux source.
    cap: Option<narf_capabilities::Cap<narf_firmware::FirmwareBlob, narf_capabilities::Read>>,
    maximum: i16,
    gain: i16,
    channel: u8,
    /// A monitor chandef's 40/80/160MHz span: every host decision then
    /// covers each of its subchannels.
    span: Option<super::phy::Span>,
    planned: i16,
    ready: AtomicBool,
}
impl Fence {
    /// The current host checks.
    fn host(&self, domain: &RegulatoryDomain) -> Result<(), &'static str> {
        if !domain.country_code.iter().all(u8::is_ascii_uppercase) {
            return Err("MVM AP current host country unavailable");
        }
        if self.emission == power::Emission::P2pGo
            && !super::super::p2p_go::host_allows(
                domain,
                super::super::native_band::Channel::legacy(self.channel)
                    .ok_or("MVM GO native channel absent")?,
            )
        {
            return Err("MVM GO current host NO_P2P prohibits initiation");
        }
        let power = power::span_power(domain, self.channel, self.span)
            .ok_or("MVM AP current host initiation/power prohibited")?;
        let ceiling = (i16::from(power) * 8 - self.gain).min(self.maximum);
        if ceiling < self.planned {
            return Err("MVM AP qualified/current ceiling tightened");
        }
        Ok(())
    }
    pub(in crate::iwlwifi) fn check(&self, domain: &RegulatoryDomain) -> Result<(), &'static str> {
        use narf_capabilities::{Cap, CapError, CapOp, Read};
        let Some(cap) = self.cap else {
            return self.host(domain);
        };
        struct Check<'a>(&'a Fence, &'a RegulatoryDomain);
        impl CapOp<narf_firmware::FirmwareBlob, Read> for Check<'_> {
            type Output = Result<(), &'static str>;
            fn execute(
                self,
                _: &Cap<narf_firmware::FirmwareBlob, Read>,
            ) -> Result<Self::Output, CapError> {
                Ok(self.0.host(self.1))
            }
        }
        cap.invoke(Check(self, domain))
            .map_err(|_| "MVM AP signed tag7 source retired")?
    }
    pub(in crate::iwlwifi) fn check_role(&self, go: bool) -> Result<(), &'static str> {
        if self.emission
            != if go {
                power::Emission::P2pGo
            } else {
                power::Emission::ApLegacy
            }
        {
            return Err("MVM AP/GO signed emission purpose differs from actual role");
        }
        Ok(())
    }
    /// A monitor injection program; an AP/GO program never qualifies it.
    pub(in crate::iwlwifi) fn check_monitor(&self) -> Result<(), &'static str> {
        if self.emission != power::Emission::MonitorInject {
            return Err("MVM monitor injection emission purpose differs from actual role");
        }
        Ok(())
    }
    /// An IBSS program; no AP/GO/monitor program qualifies an IBSS.
    pub(in crate::iwlwifi) fn check_ibss(&self) -> Result<(), &'static str> {
        if self.emission != power::Emission::Ibss {
            return Err("MVM IBSS emission purpose differs from actual role");
        }
        Ok(())
    }
    pub(in crate::iwlwifi) fn ready(&self) -> Result<(), &'static str> {
        self.ready
            .load(Ordering::Acquire)
            .then_some(())
            .ok_or("MVM AP native power receipts absent")
    }
    pub(in crate::iwlwifi) fn radiated_dbm(&self) -> Result<i8, &'static str> {
        i8::try_from(
            (self.planned + self.gain).div_euclid(8)
                + i16::from((self.planned + self.gain).rem_euclid(8) != 0),
        )
        .map_err(|_| "MVM AP radiated bound overflow")
    }
}
pub(in crate::iwlwifi) struct Plan {
    pub(super) fence: Arc<Fence>,
    // Keep the original MLME-capable power owner in its allocation through
    // planning, native acknowledgement and the final session qualification.
    prepared: Box<power::Prepared>,
}
impl Plan {
    pub(super) fn new(
        source: power::TxPowerSource,
        own: [u8; 6],
        channel: u8,
        domain: &RegulatoryDomain,
    ) -> Result<Self, &'static str> {
        Self::new_role(source, own, channel, domain, false)
    }
    pub(super) fn new_go(
        source: power::TxPowerSource,
        own: [u8; 6],
        channel: u8,
        domain: &RegulatoryDomain,
    ) -> Result<Self, &'static str> {
        Self::new_role(source, own, channel, domain, true)
    }
    /// Monitor injection on `channel` (the chandef primary) over `span`:
    /// the monitor MAC's link power is the lowest host ceiling of every
    /// subchannel, capped at the NVM default (mac80211 recalculates a
    /// monitor vif's txpower on chanctx assignment; mvm sends it through
    /// `iwl_mvm_set_tx_power`).
    pub(super) fn new_monitor(
        source: power::TxPowerSource,
        own: [u8; 6],
        channel: u8,
        span: Option<super::phy::Span>,
        domain: &RegulatoryDomain,
    ) -> Result<Self, &'static str> {
        Self::new_emission(
            source,
            own,
            channel,
            span,
            domain,
            power::Emission::MonitorInject,
        )
    }
    /// A legacy20 IBSS on `channel`: the IBSS MAC's link power is the host
    /// ceiling capped at the NVM default, as mac80211 sets the vif txpower
    /// on chanctx assignment and mvm sends it (`iwl_mvm_set_tx_power`).
    pub(super) fn new_ibss(
        source: power::TxPowerSource,
        own: [u8; 6],
        channel: u8,
        domain: &RegulatoryDomain,
    ) -> Result<Self, &'static str> {
        Self::new_emission(source, own, channel, None, domain, power::Emission::Ibss)
    }
    fn new_role(
        source: power::TxPowerSource,
        own: [u8; 6],
        channel: u8,
        domain: &RegulatoryDomain,
        go: bool,
    ) -> Result<Self, &'static str> {
        let emission = if go {
            power::Emission::P2pGo
        } else {
            power::Emission::ApLegacy
        };
        Self::new_emission(source, own, channel, None, domain, emission)
    }
    fn new_emission(
        source: power::TxPowerSource,
        own: [u8; 6],
        channel: u8,
        span: Option<super::phy::Span>,
        domain: &RegulatoryDomain,
        emission: power::Emission,
    ) -> Result<Self, &'static str> {
        let mut prepared = power::parse_retained(source, own, channel, emission)?;
        prepared.bind_span(span);
        let planned = prepared.host_ceiling(domain)?;
        let (cap, maximum, gain) = prepared.ap_source();
        let fence = Arc::new(Fence {
            emission,
            cap,
            maximum,
            gain,
            channel,
            span,
            planned,
            ready: AtomicBool::new(false),
        });
        fence.check(domain)?;
        Ok(Self { fence, prepared })
    }
    pub(in crate::iwlwifi) async fn apply(
        self,
        hw: &mut super::super::runtime::Hardware,
    ) -> Result<Box<power::Prepared>, &'static str> {
        // bss_conf.txpower: the user level bounds the AP/GO link (§3.182).
        let (chains, link) = self.prepared.ap_commands(power::Prepared::ap_user_power(
            self.fence.planned,
            hw.user_tx_power(),
        ));
        for body in chains.into_iter().chain([link]) {
            let response = hw.command(1, 0x9f, &body).await?;
            if !response.payload.is_empty() {
                return Err("MVM AP SAR/link native receipt invalid");
            }
        }
        hw.source_fence()?.invoke(|| Ok(()))?;
        let mut prepared = self.prepared;
        prepared.ap_acknowledge(self.fence.planned);
        self.fence.ready.store(true, Ordering::Release);
        Ok(prepared)
    }
}

impl super::Owner {
    /// Metadata only, with a fresh purpose9 and exact actual GO identity.
    /// The original native owner reconstructs it before accepting any record.
    pub(in crate::iwlwifi) fn go_power_request(
        &mut self,
        identity: super::super::p2p_go::Identity,
        channel: super::super::native_band::Channel,
    ) -> Result<power::PowerRequest, &'static str> {
        use alloc::{format, string::String};
        let own = self.mac.ok_or("MVM GO physical MAC absent")?;
        if !self.ap_capable()
            || !matches!(
                self.hardware.version(3, 0xfc).map(|version| version.1),
                None | Some(1 | 99)
            )
            || channel.band == super::super::native_band::Band::Six
            || channel.number == 14
            || !self
                .nvm
                .as_ref()
                .is_some_and(|nvm| nvm.channels.contains(&channel.number))
        {
            return Err("MVM GO qualification lacks actual profile/channel/NoA contract");
        }
        let base = self.transmit_power_request_for(power::Emission::P2pGo)?;
        let mut hash = narf_crypto::sha256::Sha256::new();
        hash.update(b"NARF Intel MVM exact GO physical identity and native-NoA program v9");
        hash.update(&base.binding);
        hash.update(&identity.binding(own, channel));
        let binding = hash.finalize();
        let digest: String = binding.iter().map(|b| format!("{b:02x}")).collect();
        Ok(power::PowerRequest {
            name: format!("iwlwifi/mvm-api77-p2p-go-{digest}.bin"),
            binding,
        })
    }
}
