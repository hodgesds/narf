// SPDX-License-Identifier: GPL-2.0-only OR BSD-3-Clause
// SPDX-FileCopyrightText: NARF contributors

// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.
//! SMPS toward the AP: mac80211 AUTOMATIC resolution, mvm request
//! aggregation, RLC chain info and AP RX-chain needs.
use super::*;
use narf_kernel_test::{kernel_test_in, TestResult};

fn check(f: impl FnOnce() -> Result<(), &'static str>) -> TestResult {
    f().map_or_else(TestResult::Fail, |()| TestResult::Pass)
}
fn require(condition: bool, why: &'static str) -> Result<(), &'static str> {
    condition.then_some(()).ok_or(why)
}

fn smoke_iwl_smps_rx_chain_info_and_diversity() -> TestResult {
    check(|| {
        // Two valid antennas (A|B) under BPS: no diversity.
        require(
            rx_chain_info(3, 1, 1, false) == 0x1406,
            "1/1 without diversity",
        )?;
        require(rx_chain_info(3, 1, 2, false) == 0x2406, "dynamic SMPS 1/2")?;
        require(rx_chain_info(3, 1, 1, true) == 0x2806, "CAM diversity 2/2")?;
        require(rx_chain_info(1, 1, 1, false) == 0x1402, "single antenna")?;
        require(
            !diversity_allowed(PowerScheme::Bps, 3, false),
            "BPS forbids diversity",
        )?;
        require(
            diversity_allowed(PowerScheme::Cam, 3, false),
            "CAM allows diversity",
        )?;
        require(
            !diversity_allowed(PowerScheme::Cam, 3, true),
            "driver request forbids it",
        )?;
        let rlc = rlc_command(0, 0x2406);
        require(
            rlc[..8] == [0, 0, 0, 0, 6, 0x24, 0, 0] && rlc[8..] == [0; 24],
            "RLC v2",
        )
    })
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/smps",
    smoke_iwl_smps_rx_chain_info_and_diversity
);

fn smoke_iwl_smps_automatic_follows_power_save() -> TestResult {
    check(|| {
        let mut smps = Smps::new(true, 3, PowerScheme::Bps, true);
        require(
            smps.association_mode() == Mode::Dynamic,
            "PS on: dynamic SMPS",
        )?;
        require(
            Mode::Dynamic.ht_cap_bits() == 4 && Mode::Off.ht_cap_bits() == 12,
            "HT bits",
        )?;
        require(smps.chains() == (1, 1), "unassociated chanctx")?;
        smps.associate(true, 2);
        require(
            smps.chains() == (1, 2) && smps.rx_chain_info() == 0x2406,
            "assoc chains",
        )?;
        require(smps.action().is_none(), "association carries the mode")?;
        smps.set_powersave(false);
        require(smps.action() == Some([7, 1, 0]), "SM PS disabled action")?;
        require(smps.chains() == (1, 2), "mode waits for the ACK")?;
        smps.action_complete(true);
        require(
            smps.mode() == Mode::Off && smps.chains() == (2, 2),
            "OFF after ACK",
        )?;
        smps.set_powersave(true);
        require(smps.action() == Some([7, 1, 3]), "dynamic action")?;
        smps.action_complete(false);
        require(
            smps.mode() == Mode::Off,
            "unacknowledged action keeps the mode",
        )?;
        // Firmware dual-chain request: STATIC beats AUTOMATIC.
        smps.request(Requester::Firmware, Mode::Static);
        require(smps.action() == Some([7, 1, 1]), "static action")?;
        smps.action_complete(true);
        require(
            smps.chains() == (1, 1) && smps.rx_chain_info() == 0x1406,
            "static chains",
        )?;
        smps.request(Requester::Firmware, Mode::Automatic);
        smps.action_complete(true);
        require(smps.mode() == Mode::Dynamic, "back to automatic with PS")?;
        // A non-HT association never sends the action frame.
        let mut legacy = Smps::new(true, 3, PowerScheme::Bps, true);
        legacy.associate(false, 1);
        legacy.set_powersave(false);
        require(legacy.action().is_none(), "no SMPS frame on a non-HT link")?;
        // mld (no SMPS feature) and single-antenna NICs ignore requests.
        let mut mld = Smps::new(false, 3, PowerScheme::Bps, true);
        require(
            mld.association_mode() == Mode::Off,
            "mld advertises SMPS disabled",
        )?;
        mld.request(Requester::BtCoex, Mode::Static);
        require(mld.action().is_none(), "no driver SMPS on mld")
    })
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/smps",
    smoke_iwl_smps_automatic_follows_power_save
);

fn smoke_iwl_smps_needed_rx_chains_from_ap_elements() -> TestResult {
    check(|| {
        let mut ht = alloc::vec![45, 26];
        ht.extend_from_slice(&[0; 26]);
        ht[2 + 3] = 0xff;
        require(
            needed_rx_chains(&ht, ConnMode::Ht, 2) == 1,
            "one-stream HT AP",
        )?;
        ht[2 + 4] = 0xff;
        require(
            needed_rx_chains(&ht, ConnMode::Ht, 2) == 2,
            "two-stream HT AP",
        )?;
        require(
            needed_rx_chains(&ht, ConnMode::Legacy, 2) == 1,
            "legacy association",
        )?;
        ht[2 + 6] = 0xff;
        require(
            needed_rx_chains(&ht, ConnMode::Ht, 2) == 2,
            "local chain limit",
        )?;
        let mut one = alloc::vec![45, 26];
        one.extend_from_slice(&[0; 26]);
        one[5] = 0xff;
        let mut vht = alloc::vec![191, 12, 0, 0, 0, 0, 0, 0, 0, 0];
        vht.extend_from_slice(&0xfffau16.to_le_bytes()); // NSS1..2 supported
        vht.extend_from_slice(&[0, 0]);
        one.extend_from_slice(&vht);
        require(
            needed_rx_chains(&one, ConnMode::Vht, 4) == 2,
            "VHT tx map NSS2",
        )?;
        require(
            needed_rx_chains(&one, ConnMode::Ht, 4) == 1,
            "VHT ignored for HT conn",
        )
    })
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/smps",
    smoke_iwl_smps_needed_rx_chains_from_ap_elements
);
