use super::*;
use crate::amdgpu_gfx_firmware::tests::put;
use alloc::{vec, vec::Vec};
use narf_kernel_test::{kernel_test_in, TestResult};

fn container(source: Source) -> Vec<u8> {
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
        Source::Vcn => (32, 1, 4),
        Source::Dmcub => (40, 1, 0x20003),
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
        Source::Dmcub => {
            put(&mut b, 32, 32);
            put(&mut b, 36, 32);
        }
        _ => {}
    }
    b
}

pub(crate) fn fixture(chip: Rdna3Chip) -> Firmware {
    Firmware {
        chip,
        kicker: false,
        bytes: core::array::from_fn(|i| container(Source::ALL[i])),
    }
}

fn rdna3_firmware_splits_linux_payload_types() -> TestResult {
    let expected: [&[u32]; 9] = [
        &[71, 72],
        &[2],
        &[1],
        &[4],
        &[33, 34],
        &[81, 82],
        &[22, 20, 21, 26, 48, 8],
        &[13],
        &[51],
    ];
    for (source, kinds) in Source::ALL.into_iter().zip(expected) {
        let b = container(source);
        let image = Image::parse(source, &b).unwrap();
        let got: Vec<_> = image.payloads().map(Payload::firmware_type).collect();
        assert_eq!(got, kinds, "{source:?}");
    }
    TestResult::Pass
}

fn rdna3_firmware_names_per_die_and_kicker() -> TestResult {
    assert_eq!(
        Source::Rlc.name(Rdna3Chip::Navi31, false),
        "amdgpu/gc_11_0_0_rlc.bin"
    );
    assert_eq!(
        Source::Rlc.name(Rdna3Chip::Navi31, true),
        "amdgpu/gc_11_0_0_rlc_kicker.bin"
    );
    assert_eq!(
        Source::Mes.name(Rdna3Chip::Navi32, false),
        "amdgpu/gc_11_0_3_mes_2.bin"
    );
    assert_eq!(
        Source::mes_fallback(Rdna3Chip::Navi32),
        "amdgpu/gc_11_0_3_mes.bin"
    );
    assert_eq!(
        Source::Vcn.name(Rdna3Chip::Navi33, false),
        "amdgpu/vcn_4_0_4.bin"
    );
    assert_eq!(
        Source::Dmcub.name(Rdna3Chip::Navi33, false),
        "amdgpu/dcn_3_2_1_dmcub.bin"
    );
    // Every die names nine distinct blobs; no IMU exists on discrete RDNA3.
    for chip in Rdna3Chip::ALL {
        for (i, a) in Source::ALL.into_iter().enumerate() {
            assert!(!a.name(chip, false).contains("imu"));
            for b in Source::ALL.into_iter().skip(i + 1) {
                assert_ne!(a.name(chip, false), b.name(chip, false));
            }
        }
    }
    TestResult::Pass
}

fn rdna3_firmware_rejects_phoenix_dmcub_and_bad_mes() -> TestResult {
    // Phoenix DCN 3.1 DMCUB identity must not pass as DCN 3.2.
    let mut b = container(Source::Dmcub);
    put(&mut b, 12, 0x10003);
    assert_eq!(
        Image::parse(Source::Dmcub, &b).unwrap_err(),
        Error::Unsupported
    );
    // A zero MES entry PC is refused, never handed to a queue.
    let mut b = container(Source::Mes);
    put(&mut b, 56, 0);
    put(&mut b, 60, 0);
    assert_eq!(Image::parse(Source::Mes, &b).unwrap_err(), Error::Invalid);
    TestResult::Pass
}

fn rdna3_firmware_set_validates_and_reports_mes_entries() -> TestResult {
    let firmware = Firmware {
        chip: Rdna3Chip::Navi31,
        kicker: false,
        bytes: core::array::from_fn(|i| container(Source::ALL[i])),
    };
    assert!(firmware.validate().is_ok());
    assert_eq!(firmware.chip(), Rdna3Chip::Navi31);
    assert!(!firmware.kicker());
    let addrs = firmware.mes_start_addrs().unwrap();
    assert_eq!(addrs[0] & 0xffff_ffff, 0xf0005000);
    assert_eq!(addrs[1] & 0xffff_ffff, 0xf0006000);
    TestResult::Pass
}

kernel_test_in!(
    "drivers/gpu/rdna3-firmware",
    rdna3_firmware_splits_linux_payload_types
);
kernel_test_in!(
    "drivers/gpu/rdna3-firmware",
    rdna3_firmware_names_per_die_and_kicker
);
kernel_test_in!(
    "drivers/gpu/rdna3-firmware",
    rdna3_firmware_rejects_phoenix_dmcub_and_bad_mes
);
kernel_test_in!(
    "drivers/gpu/rdna3-firmware",
    rdna3_firmware_set_validates_and_reports_mes_entries
);
