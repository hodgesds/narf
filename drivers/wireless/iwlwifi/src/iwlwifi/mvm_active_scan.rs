// SPDX-License-Identifier: GPL-2.0-only OR BSD-3-Clause
// SPDX-FileCopyrightText: NARF contributors

// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.
//! Qualified API77 UMAC probe emission from the unassociated owner. The
//! firmware's scan engine is fenced by global device power and per-chain
//! SAR before SCAN_REQ_UMAC; a link/peer power command is insufficient here.
use super::{
    power::{self, Emission, ScanFence, TxPowerSource},
    Owner, Phase,
};
use alloc::vec::Vec;
use core::{
    future::{poll_fn, Future},
    pin::pin,
    task::Poll,
};
use narf_wireless::{reg::RegulatoryDomain, BssInfo};

async fn checked<T>(
    fence: &ScanFence,
    policy: &mut (impl FnMut() -> Result<RegulatoryDomain, &'static str> + Send),
    future: impl Future<Output = Result<T, &'static str>>,
) -> Result<T, &'static str> {
    let mut future = pin!(future);
    poll_fn(|cx| {
        match policy().and_then(|domain| fence.invoke(&domain, || Ok(future.as_mut().poll(cx)))) {
            Ok(poll) => poll,
            Err(error) => Poll::Ready(Err(error)),
        }
    })
    .await
}

impl Owner {
    pub(super) fn active_scan_mask(
        &self,
        channels: &[u8],
        domain: &RegulatoryDomain,
    ) -> Result<Vec<bool>, &'static str> {
        let (permissions, ibss) = match &self.scan.permissions {
            Some(current) => (current, false),
            None => (
                self.power
                    .nvm_permissions
                    .as_ref()
                    .ok_or("MVM active scan lacks retained NVM permissions")?,
                true,
            ),
        };
        // Actual 22000 NVM flags: VALID|ACTIVE|20MHZ and, without LAR,
        // IBSS (Linux maps absence of that legacy flag to NO_IR).
        let required = 1 | (1 << 3) | (1 << 8) | if ibss { 1 << 1 } else { 0 };
        Ok(channels
            .iter()
            .map(|&channel| {
                // The common 2.4GHz template includes OFDM rates; channel14
                // remains passive rather than inventing a CCK-only profile.
                channel != 14
                    && super::super::station_api::channel_index(channel)
                        .and_then(|index| permissions.get(index))
                        .is_some_and(|flags| flags & required == required && flags & (1 << 4) == 0)
                    && super::super::connection::host_channel_power(domain, channel, true).is_some()
            })
            .collect())
    }

    pub(in crate::iwlwifi) async fn active_scan_using(
        &mut self,
        channels: &[u8],
        ssids: &[Vec<u8>],
        source: TxPowerSource,
        mut policy: impl FnMut() -> Result<RegulatoryDomain, &'static str> + Send,
    ) -> Result<Vec<BssInfo>, &'static str> {
        // Only a signed program sends REDUCE_TX_POWER before the scan.
        let signed = matches!(source, TxPowerSource::Signed(..));
        if self.phase != Phase::Configured
            || self.hardware.is_failed()
            || (signed && !self.scan_power_api())
        {
            return Err("MVM owner is not ready for qualified active scan");
        }
        let nvm = self.nvm.as_ref().ok_or("MVM active scan lacks NVM")?;
        let domain = policy()?;
        if channels.is_empty()
            || channels.len() > 51
            || channels.iter().enumerate().any(|(i, channel)| {
                !nvm.channels.contains(channel)
                    || channels[..i].contains(channel)
                    || !super::scan::passive_permitted(&domain, *channel)
            })
        {
            return Err("invalid MVM active-scan channels");
        }
        let version = self.validate_scan_profile()?;
        let local = self.mac.ok_or("MVM active scan lacks MAC")?;
        // Boxed out of line: a 3.9 KiB power owner (build/frame-budget.txt).
        let prepared = power::parse_retained(source, local, channels[0], Emission::ActiveScan)?;
        let initial = self.active_scan_mask(channels, &domain)?;
        let fence = prepared.scan_fence(channels, &initial, &domain)?;
        // Validate caller SSIDs before any native preparation command.
        super::super::scan_api::active(version, 0, channels, &initial, local, ssids)?;
        self.phase = Phase::Scanning;
        let result = async {
            self.hardware.poll()?;
            self.hardware.notifications.clear();
            checked(&fence, &mut policy, self.prepare_scan()).await?;
            let domain = policy()?;
            let active = self.active_scan_mask(channels, &domain)?;
            let fence = prepared.scan_fence(channels, &active, &domain)?;
            let request =
                super::super::scan_api::active(version, 0, channels, &active, local, ssids)?;
            // A signed program's SAR and device limit; Linux sends neither
            // before a scan (the BIOS SAR from boot stays in force).
            if let Some(chains) = prepared.scan_chain_command() {
                let reply =
                    checked(&fence, &mut policy, self.hardware.command(1, 0x9f, &chains)).await?;
                if !reply.payload.is_empty() {
                    return Err("MVM active-scan SAR receipt is malformed");
                }
            }
            if let Some(device) = fence.device_command() {
                let reply =
                    checked(&fence, &mut policy, self.hardware.command(1, 0x9f, &device)).await?;
                if !reply.payload.is_empty() {
                    return Err("MVM active-scan device power receipt is malformed");
                }
            }
            // Retire stale slot0 events received while preparing power.
            self.hardware.poll()?;
            self.hardware.notifications.clear();
            checked(&fence, &mut policy, self.hardware.command(1, 0xd, &request)).await?;
            let results = checked(&fence, &mut policy, self.scan_results_inner(channels)).await?;
            fence.invoke(&policy()?, || Ok(()))?;
            Ok(results)
        }
        .await;
        match result {
            Ok((beacons, results)) => {
                self.beacons = beacons;
                self.phase = Phase::Configured;
                Ok(results)
            }
            Err(error) => {
                self.hardware.fail();
                self.phase = Phase::Failed;
                // A firmware scan is autonomous after SCAN_REQ. Retire the
                // radio/transport through the existing DMA-stop + SW-reset
                // path rather than letting a failed host waiter leave it
                // emitting. An ambiguous stop retains every allocation.
                let _ = self.suspend_transport().await;
                Err(error)
            }
        }
    }
}
