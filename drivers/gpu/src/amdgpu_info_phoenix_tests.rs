use super::*;
use crate::amdgpu_gfx11_topology::{derive, Limits, Sample};
use narf_capabilities::Cap;
use narf_kernel_test::{kernel_test_in, TestResult};
fn fixture() -> (Snapshot, Published) {
    let gpu = crate::amdgpu_phoenix_client::tests::gpu();
    let mut snap = Snapshot::from_gpu(&gpu);
    snap.is_apu = true;
    snap.reference_clock_10khz = 10_000;
    let mut raw = Sample {
        strap0: 0x0200_0000,
        gb_addr_config: 0x343,
        ..Default::default()
    };
    raw.wgp_disable[0][0] = 1 << 16;
    raw.rb_disable[0][0] = 1 << 4;
    raw.tcc_disable = 1 << 19;
    let topology = derive(Limits::from_gc(&snap.gc.unwrap()).unwrap(), &raw).unwrap();
    let clock = crate::amdgpu_smuio14::ClockReader::new_phoenix(
        &gpu,
        Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)"),
    )
    .unwrap();
    let p = Published {
        card: 0x9d11_7001,
        did: snap.did,
        pci_rev: 0xd2,
        mall_size: 4 << 20,
        topology,
        firmware: Firmware {
            me: Version {
                ver: 0x1234,
                feature: 0x56,
            },
            pfp: Version {
                ver: 0x7788,
                feature: 0x99,
            },
            ..Default::default()
        },
        smc: 0x01020304,
        mes: [0xab012345, 0xcd056789],
        imu: 0xabcdef,
        clock,
    };
    (snap, p)
}
fn phoenix_info_reports_harvested_identity_without_extra_capabilities() -> TestResult {
    let (s, p) = fixture();
    let b = query_against(&s, Some(p), false, u::AMDGPU_INFO_DEV_INFO, [0; 4])
        .unwrap()
        .unwrap();
    // SAFETY: exact length, initialized integer-only repr(C) wire response.
    let i = unsafe { core::ptr::read_unaligned(b.as_ptr().cast::<u::DrmAmdgpuInfoDevice>()) };
    assert_eq!(
        (i.device_id, i.chip_rev, i.external_rev, i.pci_rev, i.family),
        (0x1900, 2, 3, 0xd2, u::AMDGPU_FAMILY_GC_11_0_1)
    );
    assert_eq!(i.cu_active_number, 10);
    assert_eq!(i.cu_bitmap[0], [0x3c, 0x3f, 0, 0]);
    assert_eq!(i.enabled_rb_pipes_mask, 0xe);
    assert_eq!(i.tcc_disabled_mask, 8);
    assert_eq!(i.ids_flags, u64::from(u::AMDGPU_IDS_FLAGS_FUSION));
    assert_eq!(i.gpu_counter_freq, 100_000);
    assert_eq!(i.mall_size, 4 << 20);
    assert_eq!(i.pa_sc_tile_steering_override, 0);
    assert_eq!(
        query_against(&s, None, true, u::AMDGPU_INFO_ACCEL_WORKING, [0; 4]),
        Some(Ok(0u32.to_le_bytes().to_vec()))
    );
    assert_eq!(
        query_against(&s, Some(p), false, u::AMDGPU_INFO_ACCEL_WORKING, [0; 4]),
        Some(Ok(0u32.to_le_bytes().to_vec()))
    );
    assert_eq!(
        query_against(&s, Some(p), true, u::AMDGPU_INFO_ACCEL_WORKING, [0; 4]),
        Some(Ok(1u32.to_le_bytes().to_vec()))
    );
    assert_eq!(
        query_against(&s, None, true, u::AMDGPU_INFO_DEV_INFO, [0; 4]),
        Some(Err(FsError::NoDevice))
    );
    let mut wrong = s.clone();
    wrong.did = 0x15bf;
    assert_eq!(
        query_against(&wrong, Some(p), true, u::AMDGPU_INFO_ACCEL_WORKING, [0; 4]),
        Some(Ok(0u32.to_le_bytes().to_vec()))
    );
    wrong = s;
    wrong
        .ip_blocks
        .iter_mut()
        .find(|b| b.hw_id == ip::HW_ID_GC)
        .unwrap()
        .revision = 3;
    assert_eq!(
        query_against(&wrong, Some(p), true, u::AMDGPU_INFO_DEV_INFO, [0; 4]),
        Some(Err(FsError::InvalidData))
    );
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/phoenix-info",
    phoenix_info_reports_harvested_identity_without_extra_capabilities
);
fn phoenix_firmware_queries_use_running_mes_and_loaded_metadata() -> TestResult {
    let (s, p) = fixture();
    for (kind, want) in [
        (u::AMDGPU_INFO_FW_GFX_ME, (0x1234, 0x56)),
        (u::AMDGPU_INFO_FW_GFX_PFP, (0x7788, 0x99)),
        (u::AMDGPU_INFO_FW_MES, (0x345, 0xab)),
        (u::AMDGPU_INFO_FW_MES_KIQ, (0x789, 0xcd)),
        (u::AMDGPU_INFO_FW_IMU, (0xabcdef, 0)),
        (u::AMDGPU_INFO_FW_SMC, (0x01020304, 0)),
        (u::AMDGPU_INFO_FW_GFX_CE, (0, 0)),
    ] {
        let out = query_against(
            &s,
            Some(p),
            false,
            u::AMDGPU_INFO_FW_VERSION,
            [kind, 0, 0, 0],
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            out,
            [(want.0 as u32).to_le_bytes(), (want.1 as u32).to_le_bytes()].concat()
        );
    }
    for payload in [
        [u::AMDGPU_INFO_FW_SDMA, 0, 1, 0],
        [u::AMDGPU_INFO_FW_GFX_MEC, 0, 2, 0],
        [u::AMDGPU_INFO_FW_MES, 1, 0, 0],
        [u32::MAX, 0, 0, 0],
    ] {
        assert_eq!(
            query_against(&s, Some(p), false, u::AMDGPU_INFO_FW_VERSION, payload),
            Some(Err(FsError::InvalidData))
        );
    }
    for reg in [0x263e, 0x13de] {
        assert_eq!(
            query_against(
                &s,
                Some(p),
                false,
                u::AMDGPU_INFO_READ_MMR_REG,
                [reg, 1, u32::MAX, 0]
            ),
            Some(Ok(0x343u32.to_le_bytes().to_vec()))
        );
    }
    assert_eq!(
        query_against(
            &s,
            Some(p),
            false,
            u::AMDGPU_INFO_READ_MMR_REG,
            [0x263e, 2, u32::MAX, 0]
        ),
        Some(Err(FsError::InvalidData))
    );
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/phoenix-info",
    phoenix_firmware_queries_use_running_mes_and_loaded_metadata
);
