use super::*;
use crate::amdgpu_gfx_firmware::tests::put;
use alloc::{vec, vec::Vec};
use narf_kernel_test::{kernel_test_in, TestResult};

pub(crate) fn container(source: Source) -> Vec<u8> {
    use crate::amdgpu_gfx_firmware::{tests, Source as G};
    if let Some(shared) = match source {
        Source::Pfp => Some(G::Pfp),
        Source::Me => Some(G::Me),
        Source::Mec => Some(G::Mec),
        Source::Rlc => Some(G::Rlc),
        _ => None,
    } {
        let mut b = tests::container(shared);
        put(&mut b, 12, 11);
        if source == Source::Rlc {
            put(&mut b, 4, 172);
            put(&mut b, 8, 0x20002);
        }
        return b;
    }
    let mut b = vec![0; 320];
    let (header, version, ip) = match source {
        Source::Sdma => (64, 2, 6),
        Source::Mes | Source::Mes1 => (72, 1, 11),
        Source::Imu => (48, 1, 11),
        Source::Vcn => (32, 1, 4),
        Source::Dmcub => (40, 1, 0x10003),
        _ => unreachable!(),
    };
    for (at, value) in [
        (0, 320),
        (4, header),
        (8, version),
        (12, ip),
        (16, 74),
        (20, 64),
        (24, 256),
    ] {
        put(&mut b, at, value);
    }
    b[256..288].fill(0x11);
    b[288..].fill(0x22);
    match source {
        Source::Sdma => {
            for (at, value) in [
                (36, 32),
                (40, 4),
                (44, 4),
                (48, 288),
                (52, 32),
                (56, 4),
                (60, 4),
            ] {
                put(&mut b, at, value);
            }
        }
        Source::Mes | Source::Mes1 => {
            for (at, value) in [
                (36, 32),
                (40, 256),
                (48, 32),
                (52, 288),
                (60, u32::MAX),
                (64, 0xf0100000),
                (68, u32::MAX),
            ] {
                put(&mut b, at, value);
            }
            put(
                &mut b,
                56,
                if source == Source::Mes {
                    0xf0005000
                } else {
                    0xf0006000
                },
            );
        }
        Source::Imu => {
            put(&mut b, 32, 32);
            put(&mut b, 40, 32);
            put(&mut b, 44, 32);
        }
        Source::Dmcub => {
            put(&mut b, 32, 32);
            put(&mut b, 36, 32);
        }
        _ => {}
    }
    b
}
pub(crate) fn fixture() -> Firmware {
    Firmware {
        bytes: core::array::from_fn(|i| container(Source::ALL[i])),
    }
}

fn phoenix_firmware_splits_linux_payload_types() -> TestResult {
    let expected: [&[u32]; 10] = [
        &[71, 72],
        &[2],
        &[1],
        &[4],
        &[33, 34],
        &[81, 82],
        &[68, 69],
        &[22, 20, 21, 26, 48, 8],
        &[13],
        &[51],
    ];
    for (source, kinds) in Source::ALL.into_iter().zip(expected) {
        let b = container(source);
        let image = Image::parse(source, &b).unwrap();
        let got: Vec<_> = image.payloads().map(Payload::firmware_type).collect();
        assert_eq!(got, kinds);
        if source == Source::Sdma
            || source == Source::Imu
            || source == Source::Mes
            || source == Source::Mes1
        {
            let payloads: Vec<_> = image.payloads().collect();
            assert_eq!(payloads[0].bytes(), &[0x11; 32]);
            assert_eq!(payloads[1].bytes(), &[0x22; 32]);
        }
        if source == Source::Mec {
            assert_eq!(image.payloads().next().unwrap().bytes().len(), 12);
        }
        if source == Source::Dmcub {
            assert_eq!(image.payloads().next().unwrap().bytes(), &[0x11; 32]);
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/phoenix-firmware",
    phoenix_firmware_splits_linux_payload_types
);

fn phoenix_mes_uses_two_instruction_pcs_not_a_data_pc() -> TestResult {
    assert_eq!(
        fixture().mes_start_addrs(),
        Ok([0xffff_ffff_f000_5000, 0xffff_ffff_f000_6000])
    );
    for source in [Source::Mes, Source::Mes1] {
        for (at, value) in [
            (56, 0),
            (64, 0),
            (56, 1),
            (64, 1),
            (40, 260),
            (52, 284),
            (48, u32::MAX),
        ] {
            let mut b = container(source);
            put(&mut b, at, value);
            if at == 56 && value == 0 {
                put(&mut b, 60, 0);
            }
            if at == 64 && value == 0 {
                put(&mut b, 68, 0);
            }
            assert!(Image::parse(source, &b).is_err());
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/phoenix-firmware",
    phoenix_mes_uses_two_instruction_pcs_not_a_data_pc
);

fn phoenix_firmware_rejects_truncation_foreign_ip_and_broken_spans() -> TestResult {
    for source in Source::ALL {
        let b = container(source);
        for end in 0..b.len() {
            assert!(Image::parse(source, &b[..end]).is_err());
        }
        for (at, value) in [
            (0, 0),
            (4, u32::MAX),
            (8, u32::MAX),
            (12, 12),
            (20, 0),
            (20, u32::MAX),
            (24, 1),
            (24, u32::MAX),
        ] {
            let mut bad = b.clone();
            put(&mut bad, at, value);
            assert!(Image::parse(source, &bad).is_err());
        }
    }
    for (source, at, value) in [
        (Source::Sdma, 48, 284),
        (Source::Sdma, 40, u32::MAX),
        (Source::Sdma, 60, 32),
        (Source::Imu, 36, 4),
        (Source::Imu, 44, 28),
        (Source::Dmcub, 32, 0),
        (Source::Dmcub, 36, 28),
    ] {
        let mut b = container(source);
        put(&mut b, at, value);
        assert!(Image::parse(source, &b).is_err());
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/phoenix-firmware",
    phoenix_firmware_rejects_truncation_foreign_ip_and_broken_spans
);

fn phoenix_complete_set_preflight_requires_every_image() -> TestResult {
    assert!(fixture().validate().is_ok());
    for index in 0..Source::ALL.len() {
        let mut set = fixture();
        set.bytes[index].clear();
        assert!(set.validate().is_err());
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/phoenix-firmware",
    phoenix_complete_set_preflight_requires_every_image
);

fn phoenix_firmware_exact_device_and_discovery_gate() -> TestResult {
    let mut gpu = crate::amdgpu_gfx_navi22::tests::gpu();
    for did in [
        crate::amdgpu::PHOENIX1,
        crate::amdgpu::PHOENIX2,
        crate::amdgpu::PHOENIX_HAWKPOINT1,
    ] {
        gpu.chip =
            crate::amdgpu::__test_chip_info_for_pci_id(crate::amdgpu::AMD_VENDOR, did).unwrap();
        for (b, (id, (major, minor, revision))) in gpu.ip_blocks.iter_mut().zip([
            (ip::HW_ID_GC, (11, 0, 1)),
            (ip::HW_ID_MP0, (13, 0, 4)),
            (ip::HW_ID_SDMA0, (6, 0, 1)),
            (ip::HW_ID_VCN, (4, 0, 2)),
            (ip::HW_ID_DCN, (3, 1, 4)),
        ]) {
            b.hw_id = id;
            b.major = major;
            b.minor = minor;
            b.revision = revision;
            b.num_bases = 2;
        }
        assert_eq!(check_device(&gpu), Ok(()));
        for index in 0..gpu.ip_blocks.len() {
            let old = gpu.ip_blocks[index].major;
            gpu.ip_blocks[index].major = 99;
            assert_eq!(check_device(&gpu), Err(Error::Unsupported));
            gpu.ip_blocks[index].major = old;
        }
    }
    gpu.chip = crate::amdgpu::__test_chip_info_for_pci_id(
        crate::amdgpu::AMD_VENDOR,
        crate::amdgpu::STRIX_POINT,
    )
    .unwrap();
    assert_eq!(check_device(&gpu), Err(Error::Unsupported));
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/phoenix-firmware",
    phoenix_firmware_exact_device_and_discovery_gate
);
