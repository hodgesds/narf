// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

use super::super::profile::SLEEP;
const DS_DCFCLK: u64 = 1 << 14;
const GFX_ULV: u64 = 1 << 16;
fn smu14_resume_replays_factory_workload_over_hw_init_deep_sleep() -> TestResult {
    let (_pool, mut old) = powered();
    run(old.set_power_profile(PowerProfile::Compute)).unwrap();
    let retained = old.profile;
    // A fresh PMFW owner runs every board deep sleep from hw_init again.
    // The retained profile is replayed before queue/media/display proofs.
    let (_pool, mut resumed) = powered();
    assert_eq!(resumed.profile, PowerProfile::BootupDefault);
    assert_eq!(resumed.power.unwrap().enabled & SLEEP, SLEEP & BOOT);
    run(resumed.set_power_profile(retained)).unwrap();
    run(resumed.enable_display_power()).unwrap();
    assert_eq!(resumed.profile, PowerProfile::Compute);
    assert_eq!(resumed.power.unwrap().enabled & SLEEP, 0);
    assert_eq!(
        resumed.io.commands.iter().find(|&&(m, _)| m == 0x24),
        Some(&(0x24, 32))
    );
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/rdna4-policy",
    smu14_resume_replays_factory_workload_over_hw_init_deep_sleep
);
use super::*;
fn smu14_factory_workloads_use_linux_masks_and_preserve_limits() -> TestResult {
    for (profile, mask) in [
        (PowerProfile::BootupDefault, 1),
        (PowerProfile::Fullscreen3d, 2),
        (PowerProfile::PowerSaving, 4),
        (PowerProfile::Video, 8),
        (PowerProfile::Vr, 16),
        (PowerProfile::Compute, 32),
        (PowerProfile::Window3d, 128),
    ] {
        let (_pool, mut e) = powered();
        let power = e.power;
        let limits = e.limits;
        run(e.set_power_profile(profile)).unwrap();
        assert_eq!(e.profile, profile);
        // COMPUTE also turns hw_init's deep sleep off; nothing else moves.
        let sleep = if profile.compute() { SLEEP } else { 0 };
        assert_eq!(
            e.power,
            power.map(|p| PowerStatus {
                enabled: p.enabled & !sleep,
                ..p
            })
        );
        assert_eq!(e.limits, limits);
        assert_eq!(
            e.io.commands
                .iter()
                .filter(|&&(m, _)| m == 0x24)
                .copied()
                .collect::<Vec<_>>(),
            vec![(0x24, mask)]
        );
        assert!(e
            .io
            .commands
            .iter()
            .all(|&(m, _)| matches!(m, 0xc | 0xd | 0x24) || (sleep != 0 && m == 0xa)));
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/rdna4-policy",
    smu14_factory_workloads_use_linux_masks_and_preserve_limits
);

fn smu14_compute_sleep_policy_survives_later_display_and_media_admission() -> TestResult {
    let (_pool, mut e) = powered();
    e.features |= SLEEP | (1 << 20);
    run(e.set_power_profile(PowerProfile::Compute)).unwrap();
    run(e.enable_display_power()).unwrap();
    assert_eq!(e.power.unwrap().enabled & SLEEP, 0);
    run(e.configure_media_power(true)).unwrap();
    assert_eq!(e.power.unwrap().enabled & SLEEP, 0);
    assert_ne!(e.power.unwrap().enabled & (1 << 20), 0);
    let allowed = e.power.unwrap().allowed;
    run(e.set_power_profile(PowerProfile::Video)).unwrap();
    assert_eq!(e.power.unwrap().enabled & SLEEP, allowed & SLEEP);
    run(e.set_power_profile(PowerProfile::Compute)).unwrap();
    assert_eq!(e.power.unwrap().enabled & SLEEP, 0);
    // A static media recovery must withdraw DS_VCN admission too.
    run(e.configure_media_power(false)).unwrap();
    run(e.set_power_profile(PowerProfile::BootupDefault)).unwrap();
    assert_eq!(e.power.unwrap().enabled & (1 << 44), 0);
    assert!(e.protected(e.power.unwrap().enabled));
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/rdna4-policy",
    smu14_compute_sleep_policy_survives_later_display_and_media_admission
);

/// smu_v14_0_2_set_power_profile_mode: COMPUTE runs
/// smu_v14_0_deep_sleep_control(false), every other profile (true), over
/// its walk alone. DS_DCFCLK and GFX_ULV stay as hw_init left them, and a
/// walk bit the board does not select is never sent.
fn smu14_compute_walks_only_linux_deep_sleep_bits() -> TestResult {
    let (_pool, mut e) = powered();
    let boot = e.power.unwrap().enabled;
    assert_eq!(boot & (DS_DCFCLK | GFX_ULV), DS_DCFCLK | GFX_ULV);
    run(e.set_power_profile(PowerProfile::Compute)).unwrap();
    let off = SLEEP & BOOT;
    assert!(e.io.commands.contains(&(0xa, off as u32)));
    assert!(!e.io.commands.iter().any(|&(m, _)| matches!(m, 4 | 5)));
    let power = e.power.unwrap();
    assert_eq!(power.enabled, boot & !off);
    assert_eq!(power.allowed, boot);
    e.io.commands.clear();
    run(e.set_power_profile(PowerProfile::Video)).unwrap();
    assert!(e.io.commands.contains(&(8, off as u32)));
    assert_eq!(e.power.unwrap().enabled, boot);
    let (_pool, mut e) = powered();
    e.features &= !(1 << 15);
    run(e.set_power_profile(PowerProfile::Compute)).unwrap();
    assert!(e.io.commands.contains(&(0xa, (off & !(1 << 15)) as u32)));
    assert_ne!(e.power.unwrap().enabled & (1 << 15), 0);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/rdna4-policy",
    smu14_compute_walks_only_linux_deep_sleep_bits
);

fn smu14_profile_rejection_and_partial_failure_publish_only_accepted_profiles() -> TestResult {
    let (_pool, mut e) = powered();
    e.io.reject = Some(0x24);
    assert_eq!(
        run(e.set_power_profile(PowerProfile::Video)),
        Err(Error::Rejected(0xfd))
    );
    assert_eq!(e.state, State::PowerReady);
    assert_eq!(e.profile, PowerProfile::BootupDefault);
    e.io.reject = None;
    run(e.set_power_profile(PowerProfile::Video)).unwrap();
    e.io.reject = Some(0x24);
    assert_eq!(
        run(e.set_power_profile(PowerProfile::Compute)),
        Err(Error::Rejected(0xfd))
    );
    assert_eq!(e.state, State::Failed);
    assert_eq!(e.profile, PowerProfile::Video);
    let count = e.io.commands.len();
    assert_eq!(
        run(e.set_power_profile(PowerProfile::BootupDefault)),
        Err(Error::Busy)
    );
    assert_eq!(e.io.commands.len(), count);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/rdna4-policy",
    smu14_profile_rejection_and_partial_failure_publish_only_accepted_profiles
);

fn smu14_profile_cancellation_revocation_and_lost_protection_close_the_owner() -> TestResult {
    for mode in 0..3 {
        let (_pool, mut e) = powered();
        if mode == 0 {
            e.io.stall = Some(0x24);
            let mut future = core::pin::pin!(e.set_power_profile(PowerProfile::Compute));
            assert!(future
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending());
        } else {
            if mode == 1 {
                e.io.revoke = Some((0x24, e.authority));
            } else {
                e.io.reported = Some(e.io.enabled & !(1 << 28));
            }
            assert!(run(e.set_power_profile(PowerProfile::Compute)).is_err());
        }
        assert!(matches!(e.state, State::Runtime | State::Failed));
        assert_eq!(e.profile, PowerProfile::BootupDefault);
        let count = e.io.commands.len();
        assert_eq!(
            run(e.set_power_profile(PowerProfile::Video)),
            Err(Error::Busy)
        );
        assert_eq!(e.io.commands.len(), count);
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/rdna4-policy",
    smu14_profile_cancellation_revocation_and_lost_protection_close_the_owner
);

fn tuning() -> ActivityCoefficients {
    ActivityCoefficients {
        fps: 60,
        min_type: 1,
        min_mhz: 500,
        booster_type: 0,
        booster_mhz: 1200,
        limit: 0x12345678,
        error: 0xaabbccdd,
        error_rate: 0x01020304,
    }
}
fn smu14_custom_coefficients_preserve_firmware_fields_and_replay_both_clocks() -> TestResult {
    let (_pool, mut e) = powered();
    run(e.read_profiles()).unwrap();
    let factory = e.coefficients.unwrap();
    let before = e.io.activity[6];
    run(e.set_profile_tuned(PowerProfile::Custom, [Some(tuning()), None])).unwrap();
    assert_eq!(e.profile, PowerProfile::Custom);
    assert_eq!(&e.io.activity[6][32..], &before[32..]);
    // Literal wire fields, independent of the encoder/decoder under test.
    assert_eq!(
        &e.io.activity[6][..12],
        &[0x5a, 0x5a, 60, 1, 0, 0x5a, 0xf4, 1, 0xb0, 4, 0x5a, 0x5a]
    );
    assert_eq!(&e.io.activity[6][12..20], &before[12..20]);
    assert_eq!(
        &e.io.activity[6][20..32],
        &[0x78, 0x56, 0x34, 0x12, 0xdd, 0xcc, 0xbb, 0xaa, 4, 3, 2, 1]
    );
    let gfx = e.io.activity[6][..32].to_vec();
    let fclk = ActivityCoefficients {
        fps: 30,
        ..tuning()
    };
    run(e.set_profile_tuned(PowerProfile::Custom, [None, Some(fclk)])).unwrap();
    assert_eq!(&e.io.activity[6][..32], gfx.as_slice());
    assert_eq!(e.coefficients.unwrap()[6], [tuning(), fclk]);
    assert_eq!(e.coefficients.unwrap()[3], factory[3]);
    assert!(e.io.commands.contains(&(0x24, 64)));
    assert!(!e.io.violation);
    let (_pool, mut resumed) = powered();
    run(resumed.set_profile_tuned(PowerProfile::Custom, [Some(tuning()), Some(fclk)])).unwrap();
    run(resumed.read_profiles()).unwrap();
    assert_eq!(resumed.coefficients.unwrap()[6], [tuning(), fclk]);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/rdna4-policy",
    smu14_custom_coefficients_preserve_firmware_fields_and_replay_both_clocks
);
fn smu14_custom_rejection_and_cancel_do_not_publish_partial_tuning() -> TestResult {
    for message in [0x12, 0x13, 0x24] {
        let (_pool, mut e) = powered();
        run(e.read_profiles()).unwrap();
        let cache = e.coefficients;
        e.io.reject = Some(message);
        assert_eq!(
            run(e.set_profile_tuned(PowerProfile::Custom, [Some(tuning()), None])),
            Err(Error::Rejected(0xfd))
        );
        assert_eq!(e.profile, PowerProfile::BootupDefault);
        assert_eq!(e.coefficients, cache);
        assert_eq!(
            e.state,
            if message == 0x24 {
                State::Failed
            } else {
                State::PowerReady
            }
        );
    }
    let (_pool, mut e) = powered();
    e.io.stall = Some(0x13);
    {
        let mut f =
            core::pin::pin!(e.set_profile_tuned(PowerProfile::Custom, [Some(tuning()), None]));
        assert!(f
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending());
    }
    assert_eq!(e.state, State::Runtime);
    assert_eq!(e.profile, PowerProfile::BootupDefault);
    let count = e.io.commands.len();
    assert_eq!(
        run(e.set_power_profile(PowerProfile::Video)),
        Err(Error::Busy)
    );
    assert_eq!(e.io.commands.len(), count);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/rdna4-policy",
    smu14_custom_rejection_and_cancel_do_not_publish_partial_tuning
);
