// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! amdgpu's files in the DRM device's debugfs directory
//! (`/sys/kernel/debug/dri/<minor>/`), Linux 7.4-rc6:
//!
//! - `amdgpu_firmware_info` (0444, `amdgpu_kms.c::
//!   amdgpu_debugfs_firmware_info_show`), for the bound amdgpu device whose
//!   `AMDGPU_INFO` queries the driver answers. Every line comes from the
//!   same `AMDGPU_INFO_FW_VERSION` reply a client gets. LINUX-GAP: Linux
//!   answers every firmware type it prints (zero when the image is not
//!   loaded); NARF refuses with EINVAL the types an ASIC's owner does not
//!   record (TA, MP5, most of Navi 48's), and those lines are left out
//!   rather than printed as zero. Any other error fails the read, as
//!   Linux's does.
//! - `amdgpu_pm_info` (0444, `amdgpu_pm.c::amdgpu_debugfs_pm_info_show`),
//!   for the RDNA2 and RDNA4 discrete cards whose retained owners answer
//!   `AMDGPU_INFO_SENSOR`, from that same telemetry. LINUX-GAP: the
//!   `MEM Load`, `VCN Load`, `SMC Feature Mask` and VCN power-state lines
//!   and the clock-gating section are left out: the owners do not report
//!   them. The blank lines between Linux's sections are kept.
//!
//! - `amdgpu_vbios` (0444, `amdgpu_debugfs.c::amdgpu_debugfs_init`'s
//!   `debugfs_create_blob` of `adev->bios`): the VBIOS image probe
//!   captured (ACPI VFCT, the APU VRAM shadow or the ROM registers) and
//!   keeps for the device's life, byte for byte; absent when probe found
//!   none.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use narf_filesystem::debugfs::DebugFile;
use narf_filesystem::FsError;

use crate::amdgpu_info_stats::{Backend, Pstates, Sensors};
use crate::amdgpu_uapi as uapi;

/// `AMDGPU_INFO_FW_MP5` (include/uapi/drm/amdgpu_drm.h).
const AMDGPU_INFO_FW_MP5: u32 = 0x1d;
/// `TA_FW_TYPE_PSP_XGMI` .. `TA_FW_TYPE_PSP_SECUREDISPLAY` (amdgpu_ucode.h)
/// and the names `ta_fw_name` gives them. `TA_FW_TYPE_PSP_XGMI_AUX` has no
/// name and `amdgpu_firmware_info` refuses it, so its line never prints.
const TA: [(u32, &str); 6] = [
    (2, "XGMI"),
    (3, "RAS"),
    (4, "HDCP"),
    (5, "DTM"),
    (6, "RAP"),
    (7, "SECUREDISPLAY"),
];
/// `AMDGPU_MAX_SDMA_INSTANCES`: a bound on the SDMA loop.
const MAX_SDMA: u32 = 16;

/// `amdgpu_firmware_info`'s reply `{ ver, feature }`, `None` when the type
/// is refused (EINVAL).
fn firmware(
    query: &dyn Fn(u32, [u32; 4]) -> Result<Vec<u8>, FsError>,
    fw_type: u32,
    index: u32,
) -> Result<Option<(u32, u32)>, FsError> {
    match query(uapi::AMDGPU_INFO_FW_VERSION, [fw_type, 0, index, 0]) {
        Ok(reply) if reply.len() >= 8 => Ok(Some((
            u32::from_le_bytes(reply[0..4].try_into().unwrap()),
            u32::from_le_bytes(reply[4..8].try_into().unwrap()),
        ))),
        Ok(_) => Err(FsError::InvalidData),
        Err(FsError::InvalidData) => Ok(None),
        Err(error) => Err(error),
    }
}

/// `amdgpu_debugfs_firmware_info_show` over `query` (an `AMDGPU_INFO`
/// answerer). `gc_major` is the GC IP's major version: only GFX 10 and
/// older load a separate MEC2 image, and a loaded image has a nonzero
/// version (Linux's `adev->gfx.mec2_fw` test). The CAP image is loaded for
/// SR-IOV only, likewise seen as a nonzero version.
pub(crate) fn firmware_info_text(
    query: &dyn Fn(u32, [u32; 4]) -> Result<Vec<u8>, FsError>,
    gc_major: Option<u8>,
    vbios: Option<&str>,
) -> Result<String, FsError> {
    let mut out = String::new();
    let line = |out: &mut String, name: &str, fw_type: u32, index: u32| {
        if let Some((ver, feature)) = firmware(query, fw_type, index)? {
            let _ = writeln!(
                out,
                "{name} feature version: {feature}, firmware version: {ver:#010x}"
            );
        }
        Ok::<(), FsError>(())
    };
    for (name, fw_type) in [
        ("VCE", uapi::AMDGPU_INFO_FW_VCE),
        ("UVD", uapi::AMDGPU_INFO_FW_UVD),
        ("MC", uapi::AMDGPU_INFO_FW_GMC),
        ("ME", uapi::AMDGPU_INFO_FW_GFX_ME),
        ("PFP", uapi::AMDGPU_INFO_FW_GFX_PFP),
        ("CE", uapi::AMDGPU_INFO_FW_GFX_CE),
        ("RLC", uapi::AMDGPU_INFO_FW_GFX_RLC),
        ("RLC SRLC", uapi::AMDGPU_INFO_FW_GFX_RLC_RESTORE_LIST_CNTL),
        (
            "RLC SRLG",
            uapi::AMDGPU_INFO_FW_GFX_RLC_RESTORE_LIST_GPM_MEM,
        ),
        (
            "RLC SRLS",
            uapi::AMDGPU_INFO_FW_GFX_RLC_RESTORE_LIST_SRM_MEM,
        ),
        ("RLCP", uapi::AMDGPU_INFO_FW_GFX_RLCP),
        ("RLCV", uapi::AMDGPU_INFO_FW_GFX_RLCV),
        ("MEC", uapi::AMDGPU_INFO_FW_GFX_MEC),
    ] {
        line(&mut out, name, fw_type, 0)?;
    }
    if gc_major.is_some_and(|major| major <= 10)
        && firmware(query, uapi::AMDGPU_INFO_FW_GFX_MEC, 1)?.is_some_and(|(ver, _)| ver != 0)
    {
        line(&mut out, "MEC2", uapi::AMDGPU_INFO_FW_GFX_MEC, 1)?;
    }
    for (name, fw_type) in [
        ("IMU", uapi::AMDGPU_INFO_FW_IMU),
        ("SOS", uapi::AMDGPU_INFO_FW_SOS),
        ("ASD", uapi::AMDGPU_INFO_FW_ASD),
    ] {
        line(&mut out, name, fw_type, 0)?;
    }
    // Linux skips a TA its query refuses, whatever the error.
    for (index, name) in TA {
        if let Ok(Some((ver, feature))) = firmware(query, uapi::AMDGPU_INFO_FW_TA, index) {
            let _ = writeln!(
                out,
                "TA {name} feature version: {feature:#010x}, firmware version: {ver:#010x}"
            );
        }
    }
    if let Some((ver, feature)) = firmware(query, uapi::AMDGPU_INFO_FW_SMC, 0)? {
        let [debug, minor, major, program] = ver.to_le_bytes();
        let _ = writeln!(
            out,
            "SMC feature version: {feature}, program: {program}, firmware version: \
             {ver:#010x} ({major}.{minor}.{debug})"
        );
    }
    line(&mut out, "MP5", AMDGPU_INFO_FW_MP5, 0)?;
    // `adev->sdma.num_instances`: the query refuses the first index past it.
    for index in 0..MAX_SDMA {
        let Some((ver, feature)) = firmware(query, uapi::AMDGPU_INFO_FW_SDMA, index)? else {
            break;
        };
        let _ = writeln!(
            out,
            "SDMA{index} feature version: {feature}, firmware version: {ver:#010x}"
        );
    }
    for (name, fw_type) in [
        ("VCN", uapi::AMDGPU_INFO_FW_VCN),
        ("DMCU", uapi::AMDGPU_INFO_FW_DMCU),
        ("DMCUB", uapi::AMDGPU_INFO_FW_DMCUB),
        ("TOC", uapi::AMDGPU_INFO_FW_TOC),
    ] {
        line(&mut out, name, fw_type, 0)?;
    }
    if firmware(query, uapi::AMDGPU_INFO_FW_CAP, 0)?.is_some_and(|(ver, _)| ver != 0) {
        line(&mut out, "CAP", uapi::AMDGPU_INFO_FW_CAP, 0)?;
    }
    for (name, fw_type) in [
        ("MES_KIQ", uapi::AMDGPU_INFO_FW_MES_KIQ),
        ("MES", uapi::AMDGPU_INFO_FW_MES),
        ("VPE", uapi::AMDGPU_INFO_FW_VPE),
    ] {
        line(&mut out, name, fw_type, 0)?;
    }
    if let Some(vbios) = vbios {
        let _ = writeln!(out, "VBIOS version: {vbios}");
    }
    Ok(out)
}

/// `amdgpu_debugfs_pm_info_pp` for a discrete swsmu card. `sensors` and
/// `pstates` are `None` when DPM is off or the read failed, which leaves
/// their lines out as a failed `amdgpu_dpm_read_sensor` does. Neither
/// sienna_cichlid nor smu_v14_0_2 answers VDDNB or GPU_INPUT_POWER, so
/// those lines never print; GPU_AVG_POWER is whole watts times
/// `MILLIWATT_PER_WATT`, so its hundredths are zero.
pub(crate) fn pm_info_render(sensors: Option<&Sensors>, pstates: Option<Pstates>) -> String {
    let mut out = String::from("GFX Clocks and Power:\n");
    if let Some(s) = sensors {
        let _ = writeln!(out, "\t{} MHz (MCLK)", s.memory_mhz);
        let _ = writeln!(out, "\t{} MHz (SCLK)", s.gfx_mhz);
    }
    if let Some(p) = pstates {
        let _ = writeln!(out, "\t{} MHz (PSTATE_SCLK)", p.gfx_standard);
        let _ = writeln!(out, "\t{} MHz (PSTATE_MCLK)", p.memory_standard);
    }
    if let Some(s) = sensors {
        let _ = writeln!(out, "\t{} mV (VDDGFX)", s.voltage_mv);
        let _ = writeln!(out, "\t{}.00 W (average SoC)", s.power_w);
    }
    out.push('\n');
    if let Some(s) = sensors {
        let _ = writeln!(out, "GPU Temperature: {} C", s.temperature_milli / 1000);
        let _ = writeln!(out, "GPU Load: {} %", s.load);
    }
    out.push('\n');
    // The VCN section (MP1 > 9.0.0) ends with a blank line even when its
    // sensor fails.
    out.push('\n');
    out
}

/// One read of `amdgpu_pm_info` with the owner held. A device that is not
/// ready fails the read; a failed sensor read only drops its lines.
pub(crate) async fn pm_info_text(backend: &mut impl Backend) -> Result<String, FsError> {
    if !backend.dpm_enabled()? {
        return Ok(pm_info_render(None, None));
    }
    let sensors = backend.telemetry().await.ok();
    let pstates = backend.pstates().await.ok();
    Ok(pm_info_render(sensors.as_ref(), pstates))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PmOwner {
    Rdna2,
    Rdna4,
}

/// The retained owner that answers `card`'s sensors (`dispatch_live`'s
/// routing): a discrete RDNA2 or RDNA4 board. Raphael keeps no telemetry.
fn pm_owner(card: u32) -> Option<PmOwner> {
    let (vid, did) = crate::drm_registry::pci_id(card)?;
    if vid != crate::amdgpu::AMD_VENDOR {
        None
    } else if crate::amdgpu_rdna2::for_pci_id(vid, did).is_some() {
        Some(PmOwner::Rdna2)
    } else if crate::amdgpu_rdna4::known_device(did).is_some() {
        Some(PmOwner::Rdna4)
    } else {
        None
    }
}

async fn pm_info(owner: PmOwner) -> Result<String, FsError> {
    match owner {
        PmOwner::Rdna2 => {
            let mut guard = crate::amdgpu_navi22_platform::owner().await;
            let boot = guard.as_mut().ok_or(FsError::NoDevice)?;
            pm_info_text(boot).await
        }
        PmOwner::Rdna4 => crate::amdgpu_navi48_platform::pm_info_text().await,
    }
}

/// The DRM card of the bound amdgpu device, which `AMDGPU_INFO` describes.
fn info_card() -> Option<u32> {
    let narf_bus::BusAddr::Pcie(addr) = crate::amdgpu::pci_device()?.addr else {
        return None;
    };
    (0..crate::drm_registry::count() as u32).find(|&card| {
        crate::drm_registry::driver_name(card) == Some("amdgpu")
            && crate::drm_registry::card(card)
                .and_then(|c| crate::drm_sysfs_bridge::pci_addr_for_card(&*c, card))
                == Some(addr)
    })
}

fn show_firmware_info(card: u32, out: &mut String) -> Result<(), FsError> {
    let snap = crate::amdgpu::info_snapshot().map_err(|error| match error {
        FsError::NotFound => FsError::NoDevice,
        other => other,
    })?;
    let gc_major =
        crate::amdgpu_discovery::find_ip(&snap.ip_blocks, crate::amdgpu_discovery::HW_ID_GC, 0)
            .map(|gc| gc.major);
    let vbios = crate::drm_registry::card(card);
    let query = |which, payload| crate::amdgpu_info::query_against(&snap, which, payload);
    out.push_str(&firmware_info_text(
        &query,
        gc_major,
        vbios.as_ref().and_then(|c| c.vbios_version()),
    )?);
    Ok(())
}

fn refresh() {
    // The files' callbacks run in the domain that adds them.
    let _scope = crate::domain::enter();
    let Some(card) = info_card() else {
        return;
    };
    let Some(dir) = crate::drm_debugfs::device_dir(card) else {
        return;
    };
    dir.ensure_file("amdgpu_firmware_info", || {
        DebugFile::show(0o444, move |out| show_firmware_info(card, out))
    });
    if let Some(owner) = pm_owner(card) {
        dir.ensure_file("amdgpu_pm_info", || {
            DebugFile::show_async(0o444, move || Box::pin(pm_info(owner)))
        });
    }
    if let Some(len) = crate::amdgpu::vbios_len() {
        dir.ensure_file("amdgpu_vbios", || vbios_file(len));
    }
}

/// `debugfs_create_blob("amdgpu_vbios", 0444, ...)`: `len` bytes, read at
/// any offset (`simple_read_from_buffer` over the image).
fn vbios_file(len: usize) -> DebugFile {
    DebugFile::binary(0o444, len as u64, |offset, buf| {
        crate::amdgpu::read_vbios(offset, buf).ok_or(FsError::NoDevice)
    })
}

/// `amdgpu_debugfs_firmware_init` and `amdgpu_debugfs_pm_init`: keep the
/// files in the bound card's directory as DRM cards come and go.
pub(crate) fn init() {
    if let Some(dri) = crate::drm_debugfs::dri_dir() {
        dri.set_refresh("amdgpu", refresh);
    }
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn reply(ver: u32, feature: u32) -> Result<Vec<u8>, FsError> {
        let mut v = ver.to_le_bytes().to_vec();
        v.extend_from_slice(&feature.to_le_bytes());
        Ok(v)
    }

    /// A Navi 22-like answerer: GFX, SDMA x2, SMC, a MEC2 image, refused
    /// TA and MP5; and a Navi 48-like one that records ME/PFP/MEC/VCN only
    /// and answers MEC at any index.
    fn smoke_amdgpu_debugfs_firmware_info_follows_linux() -> TestResult {
        let navi22 = |which: u32, [fw_type, _, index, _]: [u32; 4]| {
            if which != uapi::AMDGPU_INFO_FW_VERSION {
                return Err(FsError::InvalidData);
            }
            match (fw_type, index) {
                (uapi::AMDGPU_INFO_FW_GFX_MEC, 0) => reply(0x60, 0x1f),
                (uapi::AMDGPU_INFO_FW_GFX_MEC, 1) => reply(0x61, 0x1f),
                (uapi::AMDGPU_INFO_FW_SDMA, 0 | 1) => reply(0x53, 0x2a),
                (uapi::AMDGPU_INFO_FW_SMC, _) => reply(0x003a_5000, 0),
                (uapi::AMDGPU_INFO_FW_TA | AMDGPU_INFO_FW_MP5, _)
                | (uapi::AMDGPU_INFO_FW_SDMA, _) => Err(FsError::InvalidData),
                _ => reply(0, 0),
            }
        };
        let Ok(text) = firmware_info_text(&navi22, Some(10), Some("113-D5121100-100")) else {
            return TestResult::Fail("navi22 firmware_info failed");
        };
        let expect = "VCE feature version: 0, firmware version: 0x00000000\n\
            UVD feature version: 0, firmware version: 0x00000000\n\
            MC feature version: 0, firmware version: 0x00000000\n\
            ME feature version: 0, firmware version: 0x00000000\n\
            PFP feature version: 0, firmware version: 0x00000000\n\
            CE feature version: 0, firmware version: 0x00000000\n\
            RLC feature version: 0, firmware version: 0x00000000\n\
            RLC SRLC feature version: 0, firmware version: 0x00000000\n\
            RLC SRLG feature version: 0, firmware version: 0x00000000\n\
            RLC SRLS feature version: 0, firmware version: 0x00000000\n\
            RLCP feature version: 0, firmware version: 0x00000000\n\
            RLCV feature version: 0, firmware version: 0x00000000\n\
            MEC feature version: 31, firmware version: 0x00000060\n\
            MEC2 feature version: 31, firmware version: 0x00000061\n\
            IMU feature version: 0, firmware version: 0x00000000\n\
            SOS feature version: 0, firmware version: 0x00000000\n\
            ASD feature version: 0, firmware version: 0x00000000\n\
            SMC feature version: 0, program: 0, firmware version: 0x003a5000 (58.80.0)\n\
            SDMA0 feature version: 42, firmware version: 0x00000053\n\
            SDMA1 feature version: 42, firmware version: 0x00000053\n\
            VCN feature version: 0, firmware version: 0x00000000\n\
            DMCU feature version: 0, firmware version: 0x00000000\n\
            DMCUB feature version: 0, firmware version: 0x00000000\n\
            TOC feature version: 0, firmware version: 0x00000000\n\
            MES_KIQ feature version: 0, firmware version: 0x00000000\n\
            MES feature version: 0, firmware version: 0x00000000\n\
            VPE feature version: 0, firmware version: 0x00000000\n\
            VBIOS version: 113-D5121100-100\n";
        if text != expect {
            return TestResult::Fail("navi22 firmware_info text");
        }
        let navi48 = |_: u32, [fw_type, ..]: [u32; 4]| match fw_type {
            uapi::AMDGPU_INFO_FW_GFX_ME => reply(0x9a, 1),
            uapi::AMDGPU_INFO_FW_GFX_MEC => reply(0x9c, 3),
            _ => Err(FsError::InvalidData),
        };
        if firmware_info_text(&navi48, Some(12), None).as_deref()
            != Ok("ME feature version: 1, firmware version: 0x0000009a\n\
                   MEC feature version: 3, firmware version: 0x0000009c\n")
        {
            return TestResult::Fail("navi48: refused lines, no MEC2 on GFX 12");
        }
        let absent = |_: u32, _: [u32; 4]| Err::<Vec<u8>, _>(FsError::NoDevice);
        if firmware_info_text(&absent, Some(10), None) != Err(FsError::NoDevice) {
            return TestResult::Fail("a non-EINVAL error must fail the read");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/amdgpu_debugfs",
        smoke_amdgpu_debugfs_firmware_info_follows_linux
    );

    /// `amdgpu_debugfs_pm_info_pp`'s lines and units for a discrete card,
    /// and the bare sections when DPM is off.
    fn smoke_amdgpu_debugfs_pm_info_follows_linux() -> TestResult {
        let sensors = Sensors {
            gfx_mhz: 2450,
            memory_mhz: 1000,
            temperature_milli: 47_000,
            load: 3,
            power_w: 34,
            voltage_mv: 812,
            soc_voltage_mv: Some(900),
            input_power_w: Some(35),
        };
        let pstates = Pstates {
            gfx_standard: 2100,
            memory_standard: 875,
            gfx_peak: 2600,
            memory_peak: 1000,
        };
        let text = pm_info_render(Some(&sensors), Some(pstates));
        let expect = "GFX Clocks and Power:\n\
            \t1000 MHz (MCLK)\n\
            \t2450 MHz (SCLK)\n\
            \t2100 MHz (PSTATE_SCLK)\n\
            \t875 MHz (PSTATE_MCLK)\n\
            \t812 mV (VDDGFX)\n\
            \t34.00 W (average SoC)\n\
            \n\
            GPU Temperature: 47 C\n\
            GPU Load: 3 %\n\
            \n\
            \n";
        if text != expect {
            return TestResult::Fail("pm_info text");
        }
        if pm_info_render(None, None) != "GFX Clocks and Power:\n\n\n\n" {
            return TestResult::Fail("pm_info without DPM");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/amdgpu_debugfs",
        smoke_amdgpu_debugfs_pm_info_follows_linux
    );

    /// `amdgpu_vbios` returns the image probe kept, byte for byte, at any
    /// offset, with its size as `st_size`.
    fn smoke_amdgpu_debugfs_vbios_blob() -> TestResult {
        if crate::amdgpu::is_probed() {
            return TestResult::Skip("a real controller owns the global slot");
        }
        let image = crate::amdgpu_vbios::tests::fixture();
        let want = image.bytes().to_vec();
        let mut gpu = crate::amdgpu_rdna3::tests::gpu();
        gpu.vbios = Some(image);
        let prior = crate::amdgpu::__test_swap_controller(Some(gpu));
        let result = (|| {
            if crate::amdgpu::vbios_len() != Some(want.len()) {
                return TestResult::Fail("vbios_len");
            }
            let Ok(dir) = narf_filesystem::debugfs::DebugDir::root().create_dir("amdgpu-vbios-kt")
            else {
                return TestResult::Fail("scratch dir");
            };
            let _ = dir.create_file("amdgpu_vbios", vbios_file(want.len()));
            let file = dir.dir_ops().lookup("amdgpu_vbios");
            let Some(file) = file else {
                return TestResult::Fail("amdgpu_vbios missing");
            };
            if file.stat().mode.perms != 0o444 || file.stat().size != want.len() as u64 {
                return TestResult::Fail("amdgpu_vbios mode/size");
            }
            let mut got = Vec::new();
            let mut buf = [0u8; 1000];
            loop {
                let Some(Ok(n)) =
                    crate::drm_debugfs::tests::poll_once(file.read(got.len() as u64, &mut buf))
                else {
                    return TestResult::Fail("amdgpu_vbios read");
                };
                if n == 0 {
                    break;
                }
                got.extend_from_slice(&buf[..n]);
            }
            if got != want {
                return TestResult::Fail("amdgpu_vbios bytes");
            }
            TestResult::Pass
        })();
        // Not before the reads: a file that was removed answers none.
        narf_filesystem::debugfs::DebugDir::root().remove("amdgpu-vbios-kt");
        crate::amdgpu::__test_swap_controller(prior);
        result
    }
    kernel_test_in!(
        "drivers/gpu/amdgpu_debugfs",
        smoke_amdgpu_debugfs_vbios_blob
    );
}
