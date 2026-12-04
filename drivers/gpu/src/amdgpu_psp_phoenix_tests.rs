use super::*;
use crate::amdgpu_phoenix_firmware::{tests::fixture, Source};

fn phoenix_prepared() -> (Pool, Session<Fake>) {
    let (pool, mut s) = prepared();
    // Phoenix's PMFW is BIOS-resident: no invented SMU firmware upload.
    s.smc_resident = true;
    s.smc_state = SmcState::Absent;
    (pool, s)
}

fn phoenix_psp_upload_order_and_rlc_proof() -> TestResult {
    let (_pool, mut s) = phoenix_prepared();
    let set = fixture();
    let before = s.engine.io.submissions.len();
    assert_eq!(run(s.load_gfx11(&set)), Ok(()));
    assert_eq!(s.gfx_state, GfxLoadState::Accepted);
    let got: Vec<_> = s.engine.io.submissions[before..]
        .iter()
        .map(|c| (c[2], c[10]))
        .collect();
    assert_eq!(
        got,
        [
            (6, 71),
            (6, 72),
            (6, 2),
            (6, 1),
            (6, 4),
            (6, 33),
            (6, 34),
            (6, 81),
            (6, 82),
            (6, 68),
            (6, 69),
            (6, 22),
            (6, 20),
            (6, 21),
            (6, 26),
            (6, 48),
            (6, 8),
            (0x21, 0),
            (6, 13),
            (6, 51)
        ]
    );
    assert!(!s.engine.io.violation);
    assert_eq!(s.gfx_status, None);
    assert_eq!(
        run(s.wait_gfx_boot()),
        Ok(GfxBootStatus {
            cp_stat: 0,
            rlc_bootload: 1 << 31
        })
    );
    assert_eq!(s.gfx_state, GfxLoadState::BootComplete);
    assert_eq!(run(s.load_gfx11(&set)), Err(Error::Busy));
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/phoenix-firmware",
    phoenix_psp_upload_order_and_rlc_proof
);

fn phoenix_psp_validates_complete_set_before_any_upload() -> TestResult {
    let (_pool, mut s) = phoenix_prepared();
    let before = s.engine.io.submissions.len();
    for source in Source::ALL {
        let mut set = fixture();
        set.invalidate_for_test(source);
        assert_eq!(run(s.load_gfx11(&set)), Err(Error::Invalid));
        assert_eq!(s.gfx_state, GfxLoadState::Absent);
        assert_eq!(s.engine.io.submissions.len(), before);
    }
    s.smc_resident = false;
    assert_eq!(run(s.load_gfx11(&fixture())), Err(Error::Busy));
    assert_eq!(s.engine.io.submissions.len(), before);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/phoenix-firmware",
    phoenix_psp_validates_complete_set_before_any_upload
);

fn phoenix_psp_partial_upload_is_failed_and_cannot_restart() -> TestResult {
    for kind in [71, 72, 33, 81, 69, 8, 13, 51] {
        let (_pool, mut s) = phoenix_prepared();
        s.engine.io.reject_command = Some(6);
        s.engine.io.reject_type = Some(kind);
        s.engine.io.reject = 1;
        assert!(run(s.load_gfx11(&fixture())).is_err());
        assert_eq!(s.gfx_state, GfxLoadState::Failed);
        assert_eq!(s.engine.io.submissions.last().unwrap()[10], kind);
        let before = s.engine.io.submissions.len();
        assert_eq!(run(s.load_gfx11(&fixture())), Err(Error::Busy));
        assert_eq!(run(s.wait_gfx_boot()), Err(Error::Busy));
        assert_eq!(s.engine.io.submissions.len(), before);
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/phoenix-firmware",
    phoenix_psp_partial_upload_is_failed_and_cannot_restart
);

fn phoenix_psp_cancelled_upload_retains_published_memory() -> TestResult {
    for kind in [Some(71), Some(69), None, Some(51)] {
        for revoke in [false, true] {
            let (pool, mut s) = phoenix_prepared();
            s.engine.io.stall_command = Some(if kind.is_none() { 0x21 } else { 6 });
            s.engine.io.stall_type = kind;
            s.engine.io.poll_limit = 64;
            let set = fixture();
            let authority = s.engine.authority;
            let available = pool.available();
            {
                let mut future = core::pin::pin!(s.load_gfx11(&set));
                let mut cx = Context::from_waker(Waker::noop());
                for _ in 0..24 {
                    assert!(future.as_mut().poll(&mut cx).is_pending());
                }
                if revoke {
                    authority.revoke();
                    assert_eq!(run(future), Err(Error::Revoked));
                }
            }
            assert_eq!(
                s.gfx_state,
                if revoke {
                    GfxLoadState::Failed
                } else {
                    GfxLoadState::Loading
                }
            );
            let last = s.engine.io.submissions.last().unwrap();
            assert_eq!(last[2], if kind.is_none() { 0x21 } else { 6 });
            if let Some(kind) = kind {
                assert_eq!(last[10], kind);
                assert!(s.payload.is_some());
                assert!(pool.available() < available);
            }
            let before = s.engine.io.submissions.len();
            assert_eq!(run(s.load_gfx11(&set)), Err(Error::Busy));
            assert_eq!(s.engine.io.submissions.len(), before);
            // SAFETY: no actual consumer exists, but even model teardown
            // must refuse while an issued PSP command is outstanding.
            assert_eq!(unsafe { run(s.stop()) }, Err(Error::Busy));
        }
    }
    let (_, mut s) = phoenix_prepared();
    s.engine.io.stall_command = Some(0x21);
    assert_eq!(run(s.load_gfx11(&fixture())), Err(Error::Timeout));
    assert_eq!(s.gfx_state, GfxLoadState::Failed);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/phoenix-firmware",
    phoenix_psp_cancelled_upload_retains_published_memory
);

fn phoenix_psp_bad_rlc_status_never_claims_boot_complete() -> TestResult {
    for status in [
        GfxBootStatus {
            cp_stat: 1,
            rlc_bootload: 1 << 31,
        },
        GfxBootStatus {
            cp_stat: 0,
            rlc_bootload: 0,
        },
        GfxBootStatus {
            cp_stat: u32::MAX,
            rlc_bootload: u32::MAX,
        },
    ] {
        let (_pool, mut s) = phoenix_prepared();
        assert_eq!(run(s.load_gfx11(&fixture())), Ok(()));
        s.engine.io.gfx_samples = vec![status];
        assert!(run(s.wait_gfx_boot()).is_err());
        assert_eq!(s.gfx_state, GfxLoadState::Failed);
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/phoenix-firmware",
    phoenix_psp_bad_rlc_status_never_claims_boot_complete
);
