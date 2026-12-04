// SPDX-License-Identifier: GPL-2.0-only OR BSD-3-Clause
// SPDX-FileCopyrightText: NARF contributors

// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.
//! Gen2 station channel switch: the switched / adopted negotiated profile,
//! its TLC width (rs-fw.c) and the HT/VHT operation chandef (mac80211
//! `ieee80211_chandef_{ht,vht}_oper`).
use super::*;
use narf_kernel_test::{kernel_test_in, TestResult};

fn check(f: impl FnOnce() -> Result<(), &'static str>) -> TestResult {
    f().map_or_else(TestResult::Fail, |()| TestResult::Pass)
}
fn require(condition: bool, why: &'static str) -> Result<(), &'static str> {
    condition.then_some(()).ok_or(why)
}
fn def(primary: u8, width: u8, center: u8) -> csa::Chandef {
    csa::Chandef {
        primary,
        width,
        center,
    }
}

/// A VHT80 association profile on 36 (centre 42), two VHT streams to MCS9.
fn vht80() -> Profile {
    let ac = narf_wireless::wmm::Ac {
        aifsn: 3,
        ecw_min: 4,
        ecw_max: 10,
        txop: 0,
        admission_control: false,
    };
    let mut operation = [0; 22];
    operation[0] = 36;
    operation[1] = 5;
    Profile {
        wmm: narf_wireless::wmm::Parameters {
            ac: [ac; 4],
            parameter_set_count: 0,
            uapsd: false,
        },
        ht: true,
        he: None,
        tx_amsdu: false,
        tx_mcs: 0xff,
        tx_mcs2: 0xff,
        rx_nss2: true,
        tx_sgi: true,
        rx_sgi: true,
        rx_ldpc: true,
        rx_stbc: true,
        tx_ldpc: false,
        tx_stbc: false,
        width40: true,
        tx_sgi40: true,
        rx_sgi40: true,
        width80: true,
        vht: true,
        vht_tx_map: 0xfffa,
        tx_sgi80: true,
        rx_sgi80: true,
        width160: false,
        tx_sgi160: false,
        rx_sgi160: false,
        vht_operation: [1, 42, 0, 0xfa, 0xff],
        protection: 0,
        dynamic_smps: false,
        ampdu_exp: 3,
        density: 0,
        operation,
        twt_policy: 0,
    }
}

/// HT capability/operation and VHT capability/operation elements.
fn elements(ht: [u8; 22], vht: [u8; 5]) -> alloc::vec::Vec<u8> {
    let mut ies = alloc::vec![45, 26];
    ies.extend_from_slice(&[0; 26]);
    ies.extend_from_slice(&[61, 22]);
    ies.extend_from_slice(&ht);
    ies.extend_from_slice(&[191, 12]);
    ies.extend_from_slice(&[0; 12]);
    ies.extend_from_slice(&[192, 5]);
    ies.extend_from_slice(&vht);
    ies
}

fn smoke_iwl_mvm_csa_switched_profile_width() -> TestResult {
    check(|| {
        let base = vht80();
        let mut ht = base.operation;
        ht[0] = 52;
        ht[1] = 7; // below, any width
        let ies = elements(ht, [0, 0, 0, 0xfa, 0xff]);
        // A switch to 52 at 40 MHz (below) keeps VHT at 40 MHz.
        let p = switched_profile(&base, def(52, 1, 50), &ies)?;
        require(p.width40 && !p.width80 && !p.width160, "40 MHz flags")?;
        require(p.vht && p.operation == ht, "VHT kept, HT operation taken")?;
        require(p.vht_operation == [0, 0, 0, 0xfa, 0xff], "VHT operation")?;
        let tlc = p.tlc(3, 0xff0, 3)?;
        require(tlc[4] == 1 && tlc[5] == 2, "TLC 40 MHz VHT")?;
        require(
            u16::from_le_bytes([tlc[12], tlc[13]]) == 0x3ff,
            "MCS0-9 at 40",
        )?;
        // 20 MHz: MCS9 is invalid for VHT (rs_fw_vht_set_enabled_rates).
        let p = switched_profile(&base, def(52, 0, 52), &ies)?;
        require(!p.width40 && !p.width80, "20 MHz flags")?;
        let tlc = p.tlc(3, 0xff0, 3)?;
        require(tlc[4] == 0, "TLC 20 MHz")?;
        require(
            u16::from_le_bytes([tlc[12], tlc[13]]) == 0x1ff
                && u16::from_le_bytes([tlc[16], tlc[17]]) == 0x1ff,
            "MCS9 dropped at 20 per stream",
        )?;
        // Never wider than the association: 80 stays 80 at most.
        let p = switched_profile(&base, def(100, 2, 106), &ies)?;
        require(p.width80 && !p.width160 && profile_width(&p) == 2, "80")?;
        // A switch without the AP's HT operation is refused.
        require(
            switched_profile(&base, def(52, 1, 50), &[]).is_err(),
            "missing HT operation",
        )?;
        // A legacy (non-HT) profile needs no elements.
        let mut legacy = base;
        legacy.ht = false;
        legacy.vht = false;
        require(
            switched_profile(&legacy, def(52, 0, 52), &[]).is_ok(),
            "legacy",
        )?;
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/csa",
    smoke_iwl_mvm_csa_switched_profile_width
);

fn smoke_iwl_mvm_csa_operation_chandef() -> TestResult {
    check(|| {
        // 48 with its secondary below (44/48, centre 46): 40/44 is no HT40
        // pair, so 44 itself has no HT40- (iwl-nvm-parse NO_HT40MINUS).
        let mut ht = [0; 22];
        ht[0] = 48;
        ht[1] = 7; // below + width
        require(
            operation_chandef(ht, None, false) == Some(def(48, 1, 46)),
            "HT40 below",
        )?;
        // STA channel width 0 is 20 MHz whatever the offset says.
        ht[1] = 3;
        require(
            operation_chandef(ht, None, false) == Some(def(48, 0, 48)),
            "HT20 by width",
        )?;
        ht[1] = 7;
        require(
            operation_chandef(ht, Some([1, 42, 0, 0, 0]), false) == Some(def(48, 2, 42)),
            "VHT80",
        )?;
        require(
            operation_chandef(ht, Some([1, 42, 50, 0, 0]), false) == Some(def(48, 3, 50)),
            "VHT160 (CCFS1)",
        )?;
        require(
            operation_chandef(ht, Some([0, 0, 0, 0, 0]), false) == Some(def(48, 1, 46)),
            "VHT op 20/40 uses HT",
        )?;
        // 44 below names the 40/44 non-pair.
        ht[0] = 44;
        require(
            operation_chandef(ht, None, false).is_none(),
            "HT40- on 44 accepted",
        )?;
        // 2.4 GHz ignores VHT; HT40 above on 1.
        let mut ht = [0; 22];
        ht[0] = 1;
        ht[1] = 5;
        require(
            operation_chandef(ht, Some([1, 42, 0, 0, 0]), true) == Some(def(1, 1, 3)),
            "2.4 GHz HT40",
        )?;
        require(span_of(def(44, 0, 44)).is_none(), "20 MHz span")?;
        require(
            span_of(def(44, 2, 42))
                == Some(Span {
                    center: 42,
                    width: 2,
                }),
            "80 MHz span",
        )?;
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/csa",
    smoke_iwl_mvm_csa_operation_chandef
);

fn smoke_iwl_mvm_csa_post_beacon_adoption() -> TestResult {
    check(|| {
        let base = vht80();
        let mut ht = base.operation;
        ht[0] = 100;
        ht[1] = 5; // above
        let mut vht = [1, 106, 0, 0xfa, 0xff];
        let switched = switched_profile(&base, def(100, 2, 106), &elements(ht, vht))?;
        // The AP's real beacon on 100 marks non-greenfield STAs present
        // (no protection change) and reports its VHT MCS set differently:
        // adopted as the retained profile.
        ht[2] = 4;
        vht[3] = 0xfe;
        let ies = elements(ht, vht);
        let adopted = adopted_profile(&switched, &ies, def(100, 2, 106), 2)?;
        require(
            adopted.operation == ht && adopted.vht_operation == vht,
            "operation adopted",
        )?;
        require(adopted.matches_beacon_ops(&ies), "later beacons match")?;
        // An AP wider than the association is limited to it.
        let wide = elements(ht, [1, 106, 114, 0xfa, 0xff]);
        require(
            adopted_profile(&switched, &wide, def(100, 2, 106), 2).is_ok(),
            "160 AP limited to 80",
        )?;
        // A different chandef, or a protection change, is a changed profile.
        let narrow = elements(ht, [0, 0, 0, 0xfa, 0xff]);
        require(
            adopted_profile(&switched, &narrow, def(100, 2, 106), 2).is_err(),
            "AP narrower than the switch",
        )?;
        let mut protected = ht;
        protected[2] = 1;
        require(
            adopted_profile(&switched, &elements(protected, vht), def(100, 2, 106), 2).is_err(),
            "protection changed",
        )?;
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/csa",
    smoke_iwl_mvm_csa_post_beacon_adoption
);

impl Profile {
    /// The HT/VHT operation part of `matches_beacon` (the test elements
    /// carry no WMM parameters).
    fn matches_beacon_ops(&self, ies: &[u8]) -> bool {
        ApElements::parse(ies).is_ok_and(|ap| {
            ap.ht_operation() == Some(self.operation)
                && (!self.vht || ap.vht_operation() == Some(self.vht_operation))
        })
    }
}
