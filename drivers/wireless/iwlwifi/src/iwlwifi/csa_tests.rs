// SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause
//! Station channel-switch following: CSA/ECSA element and action parsing
//! (spectmgmt.c), the mlme.c state machine and the firmware notification
//! and command encodings (fw/api/mac-cfg.h).
use super::*;
use narf_kernel_test::{kernel_test_in, TestResult};

fn check(f: impl FnOnce() -> Result<(), &'static str>) -> TestResult {
    f().map_or_else(TestResult::Fail, |()| TestResult::Pass)
}
fn require(condition: bool, why: &'static str) -> Result<(), &'static str> {
    condition.then_some(()).ok_or(why)
}
fn def(primary: u8, width: u8, center: u8) -> Chandef {
    Chandef {
        primary,
        width,
        center,
    }
}

fn smoke_iwl_csa_elements_and_targets() -> TestResult {
    check(|| {
        // CSA to 44, quiet, count 5, with SCO above and a wide-bandwidth
        // switch (in the wrapper) to 80 MHz centred on 42.
        let ies = [
            0, 2, b'h', b'i', 37, 3, 1, 44, 5, 62, 1, 1, 196, 5, 194, 3, 1, 42, 0,
        ];
        let ann = announcement(&ies, None).ok_or("CSA not found")?;
        require(
            ann == Announcement {
                mode: 1,
                channel: 44,
                count: 5,
                operating_class: None,
                secondary_offset: Some(1),
                wide: Some([1, 42, 0]),
            },
            "CSA fields",
        )?;
        let t = parse(Some(ann), false, Mode::Vht, 2)?.ok_or("no target")?;
        require(
            t.ap == def(44, 2, 42) && t.oper == def(44, 2, 42),
            "VHT80 target",
        )?;
        require(t.block_tx && t.count == 5, "mode/count")?;
        // An HT connection reads it as HT40 (validate_chandef_by_ht_vht_oper).
        let t = parse(Some(ann), false, Mode::Ht, 1)?.ok_or("no HT target")?;
        require(t.oper == def(44, 1, 46), "HT40 above")?;
        // A 20 MHz connection limit downgrades to the primary 20.
        let t = parse(Some(ann), false, Mode::Vht, 0)?.ok_or("no 20 target")?;
        require(t.oper == def(44, 0, 44), "20 MHz limit")?;
        // Legacy: no SCO/wide; 2.4 GHz HT without SCO is HT20.
        let t = parse(Some(ann), false, Mode::Legacy, 2)?.ok_or("legacy")?;
        require(t.oper == def(44, 0, 44), "legacy 20")?;
        // ECSA (class 128 = 80 MHz) wins over the CSA.
        let ies = [37, 3, 0, 36, 2, 60, 4, 0, 128, 52, 3];
        let ann = announcement(&ies, None).ok_or("ECSA")?;
        require(
            ann.channel == 52 && ann.operating_class == Some(128) && ann.mode == 0,
            "ECSA preferred",
        )?;
        let t = parse(Some(ann), false, Mode::Vht, 2)?.ok_or("class target")?;
        // No SCO: HT20, then the class's 80 MHz (compatible) is used.
        require(t.oper == def(52, 2, 58) && t.ap == t.oper, "class 80")?;
        // An ECSA naming an unknown class falls back to the CSA.
        let ann = announcement(&[37, 3, 0, 6, 1, 60, 4, 0, 200, 52, 3], None).ok_or("fallback")?;
        require(
            ann.channel == 6 && ann.operating_class.is_none(),
            "CSA fallback",
        )?;
        // 2.4 GHz association, CSA to channel 36 (unknown in 2.4 GHz).
        require(
            parse(Some(ann_to(36)), true, Mode::Ht, 1).is_err(),
            "band mismatch is invalid",
        )?;
        require(parse(None, true, Mode::Ht, 1) == Ok(None), "no CSA")?;
        // SCO below on 44 names no HT40 pair (cfg80211_chandef_usable).
        let mut bad = ann_to(44);
        bad.secondary_offset = Some(3);
        require(
            parse(Some(bad), false, Mode::Vht, 2).is_err(),
            "invalid HT40",
        )?;
        Ok(())
    })
}
fn ann_to(channel: u8) -> Announcement {
    Announcement {
        mode: 0,
        channel,
        count: 3,
        operating_class: None,
        secondary_offset: None,
        wide: None,
    }
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/csa",
    smoke_iwl_csa_elements_and_targets
);

fn smoke_iwl_csa_chandef_downgrade_and_compat() -> TestResult {
    check(|| {
        let c160 = Chandef::one_sixty(36, 50).ok_or("160")?;
        require(c160.downgrade() == def(36, 2, 42), "160 -> primary 80")?;
        require(
            def(36, 2, 42).downgrade() == def(36, 1, 38),
            "80 -> primary 40",
        )?;
        require(def(48, 2, 42).downgrade() == def(48, 1, 46), "upper 40")?;
        require(def(36, 1, 38).downgrade() == def(36, 0, 36), "40 -> 20")?;
        require(def(36, 2, 42).compatible(def(36, 1, 38)), "compatible")?;
        require(def(40, 2, 42).compatible(def(40, 1, 38)), "primary 40")?;
        require(!def(36, 1, 38).compatible(def(40, 1, 38)), "other primary")?;
        require(Chandef::forty(40, 1).is_none(), "40/44 is no HT40 pair")?;
        require(Chandef::forty(153, 3) == Some(def(153, 1, 151)), "149/153")?;
        require(Chandef::eighty(36, 46).is_none(), "bad 80 centre")?;
        require(
            def(36, 2, 42).nl80211() == (5180, 3, 5210),
            "nl80211 chandef",
        )?;
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/csa",
    smoke_iwl_csa_chandef_downgrade_and_compat
);

fn smoke_iwl_csa_station_state_machine() -> TestResult {
    check(|| {
        let current = def(36, 1, 38);
        let target = Target {
            ap: def(44, 1, 46),
            oper: def(44, 1, 46),
            block_tx: true,
            count: 4,
        };
        let mut st = Station::default();
        // Unprotected public ECSA: only blocks TX.
        require(
            st.process(Source::UnprotectedAction, Ok(Some(target)), current, |_| {
                true
            }) == Event::None
                && st.blocked_tx
                && !st.active(),
            "unprotected blocks only",
        )?;
        // A beacon without CSA lifts that block.
        require(
            st.process(Source::Beacon, Ok(None), current, |_| true) == Event::None
                && !st.blocked_tx,
            "beacon unblocks",
        )?;
        // Unprotected invalid frames are ignored; a beacon's invalid CSA drops.
        require(
            st.process(Source::UnprotectedAction, Err("x"), current, |_| true) == Event::None,
            "unprotected invalid ignored",
        )?;
        require(
            matches!(
                st.process(Source::Beacon, Err("x"), current, |_| true),
                Event::Disconnect(_)
            ),
            "invalid beacon CSA disconnects",
        )?;
        let mut st = Station::default();
        require(
            st.process(Source::Beacon, Ok(Some(target)), current, |_| true) == Event::Start(target),
            "beacon starts",
        )?;
        require(st.active() && st.blocked_tx, "active quiet")?;
        // Further beacons with the CSA, and any action, change nothing.
        require(
            st.process(Source::Beacon, Ok(Some(target)), current, |_| true) == Event::None,
            "rx_beacon early return",
        )?;
        require(
            st.process(Source::ProtectedAction, Ok(Some(target)), current, |_| true) == Event::None,
            "action disregarded",
        )?;
        // Firmware switch start, then the channel moves.
        require(st.firmware_started() && st.switching(), "fw start")?;
        st.switched();
        require(st.waiting_beacon(), "waiting beacon")?;
        require(
            st.process(Source::Beacon, Ok(None), target.oper, |_| true) == Event::PostBeacon,
            "post beacon",
        )?;
        require(!st.active() && !st.blocked_tx, "finished")?;
        // Abort: CSA vanished from the beacon before the switch.
        let mut st = Station::default();
        let _ = st.process(Source::Beacon, Ok(Some(target)), current, |_| true);
        require(
            st.process(Source::Beacon, Ok(None), current, |_| true) == Event::Abort && !st.active(),
            "abort",
        )?;
        // Firmware start without a known CSA: cancel.
        require(!st.firmware_started(), "cancel unknown start")?;
        // Same channel: ignored unless a quiet beacon CSA.
        let same = Target {
            ap: current,
            oper: current,
            block_tx: false,
            count: 2,
        };
        require(
            st.process(Source::Beacon, Ok(Some(same)), current, |_| true) == Event::None
                && !st.active(),
            "same channel ignored",
        )?;
        let quiet_same = Target {
            block_tx: true,
            ..same
        };
        require(
            st.process(Source::Beacon, Ok(Some(quiet_same)), current, |_| true)
                == Event::Start(quiet_same),
            "quiet same-channel beacon CSA",
        )?;
        // Band change and an unusable target disconnect.
        let mut st = Station::default();
        let other_band = Target {
            ap: def(6, 0, 6),
            oper: def(6, 0, 6),
            block_tx: false,
            count: 1,
        };
        require(
            matches!(
                st.process(Source::Beacon, Ok(Some(other_band)), current, |_| true),
                Event::Disconnect(_)
            ),
            "band change",
        )?;
        let mut st = Station::default();
        require(
            matches!(
                st.process(Source::ProtectedAction, Ok(Some(target)), current, |_| {
                    false
                }),
                Event::Disconnect(_)
            ) && st.blocked_tx,
            "unusable target keeps TX blocked for the drop",
        )?;
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/csa",
    smoke_iwl_csa_station_state_machine
);

fn smoke_iwl_csa_firmware_and_actions() -> TestResult {
    check(|| {
        require(
            start_notif_id(&[0x05, 0x02, 0, 0], 1) == Some(5),
            "v1 id_and_color",
        )?;
        require(start_notif_id(&[1, 0, 0, 0], 3) == Some(1), "v3 link id")?;
        require(start_notif_id(&[1, 0], 3).is_none(), "short notif")?;
        require(
            error_disconnects(&[0, 0, 0, 0, 1, 0, 0, 0]) == Some(0),
            "COUNT_ERROR",
        )?;
        require(
            error_disconnects(&[0, 0, 0, 0, 4, 0, 0, 0]).is_none(),
            "LONG_TX_BLOCK keeps the link",
        )?;
        require(
            error_disconnects(&[2, 0, 0, 0, 8, 0, 0, 0]) == Some(2),
            "TX_BLOCK_TIMER_EXPIRED",
        )?;
        require(cancel_command(1) == [1, 0, 0, 0], "cancel layout")?;
        require(START_NOTIF == (3, 0xff) && ERROR_NOTIF == (3, 0xf9), "ids")?;
        require(CANCEL_CMD == (3, 6), "cancel id")?;
        // Spectrum-management CSA action.
        let (source, ann) = action(&[0, 4, 37, 3, 0, 44, 3], false).ok_or("spectrum")?;
        require(
            source == Source::ProtectedAction && ann.is_some_and(|a| a.channel == 44),
            "spectrum CSA",
        )?;
        // Public ECSA (unprotected) and protected dual.
        let (source, ann) = action(&[4, 4, 1, 115, 40, 2], false).ok_or("public")?;
        require(
            source == Source::UnprotectedAction
                && ann.is_some_and(|a| a.channel == 40 && a.mode == 1 && a.count == 2),
            "public ECSA",
        )?;
        require(
            action(&[9, 4, 1, 115, 40, 2], false).is_none(),
            "dual needs protection",
        )?;
        require(
            action(&[9, 4, 1, 115, 40, 2], true).is_some_and(|(s, _)| s == Source::ProtectedAction),
            "protected dual",
        )?;
        require(action(&[3, 0, 1], false).is_none(), "BA action")?;
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/csa",
    smoke_iwl_csa_firmware_and_actions
);

fn smoke_iwl_csa_retarget_operation_elements() -> TestResult {
    check(|| {
        let mut ht = [0u8; 22];
        ht[0] = 36;
        ht[1] = 5; // above, STA width
        let mut ies = alloc::vec![61, 22];
        ies.extend_from_slice(&ht);
        ies.extend_from_slice(&[192, 5, 1, 42, 0, 0xfc, 0xff, 37, 3, 0, 52, 1]);
        let out = retarget_operation(&ies, def(56, 2, 58));
        require(
            out[2] == 56 && out[3] & 7 == 7,
            "HT op: primary 56, below + width",
        )?;
        let vht = &out[24..31];
        require(vht == [192, 5, 1, 58, 0, 0xfc, 0xff], "VHT op 80 @ 58")?;
        require(out.len() == 31, "CSA element dropped")?;
        let out = retarget_operation(&ies, def(40, 0, 40));
        require(out[2] == 40 && out[3] & 7 == 0, "HT20")?;
        require(out[26..29] == [0, 0, 0], "VHT 20/40")?;
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/csa",
    smoke_iwl_csa_retarget_operation_elements
);
