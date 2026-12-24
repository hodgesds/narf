// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Navi22 board PowerPlay preparation. Linux smu_v11_0_setup_pptable and
//! sienna_cichlid_setup_pptable select the SKU table, then overlay VBIOS board
//! wiring. Layouts: smu_v11_0_7_pptable.h, smu11_driver_if_sienna_cichlid.h,
//! atomfirmware.h. No ATOM execution or overdrive settings are applied.
use crate::{amdgpu_smu_navi22 as smu, amdgpu_vbios::Vbios, atombios};
use alloc::vec::Vec;
use narf_bus::{BusDevice, BusDeviceCap};
use narf_capabilities::{Cap, CapError, CapOp, Write};

// sizeof/offsetof from the primary headers. Navy Flounder's observed wire
// revision is 16.0 / format 0x81, with the shared 1668-byte PPTable_t
// layout (not Sienna Cichlid's 15.0 / 0x80). The firmware SKU uses version
// 1; MSI RX 6750 XT VBIOS 113-MSITV398MH.310 uses version 6. Linux's
// sienna_cichlid_store_powerplay_table uses the same PPTable_t for both.
// linux: n/a (smu_11_0_7_powerplay_table.smc_pptable at byte 802, probe-verified; header not in checker sets)
const DRIVER_BYTES: usize = 802;
pub(crate) const SMC_BYTES: usize = 1668; // linux: sizeof(PPTable_t)
#[cfg(feature = "kernel-test")]
const TABLE_BYTES: usize = DRIVER_BYTES + SMC_BYTES;
#[cfg(feature = "kernel-test")]
// linux: offsetof(PPTable_t, I2cControllers)
const BOARD_START: usize = 1344;
// after BoardReserved[11], before MmHubPadding
#[cfg(feature = "kernel-test")]
// linux: offsetof(PPTable_t, MmHubPadding)
const BOARD_END: usize = 1636;
// linux: offsetof(PPTable_t, FreqTableGfx)
const GFX_CLOCKS: usize = 524; // FreqTableGfx[16]
const BOARD_RESERVED: usize = 1592; // linux: offsetof(PPTable_t, BoardReserved)

// smu11_driver_if_sienna_cichlid.h. The board-independent part of
// `sienna_cichlid_init_allowed_features`; `BootPolicy::with_init` adds BACO,
// link DPM, ACDC and the opted-in deep sleep, hub power gating and GFXOFF.
// RSMU_SMN_CG (44) and DF_CSTATE (45) are in every
// sienna_cichlid_init_allowed_features mask; with PMFW-centralized C-state
// management (MP0 11.0.11) PMFW owns the DF C-states. DPM_GFX_GPO (2) comes
// with DPM_GFXCLK as in Linux (PP_SCLK_DPM_MASK), and DPM_MP0CLK (6) is
// unconditional there. FW_DSTATE (19), also unconditional in Linux, comes
// with the deep-sleep opt-in (`ds`), as `amdgpu.rdna2_pg` groups it.
// linux: (1ULL << FEATURE_DPM_PREFETCHER_BIT) | (1ULL << FEATURE_DPM_GFXCLK_BIT) | (1ULL << FEATURE_DPM_GFX_GPO_BIT) | (1ULL << FEATURE_DPM_MP0CLK_BIT) | (1ULL << FEATURE_PPT_BIT) | (1ULL << FEATURE_TDC_BIT) | (1ULL << FEATURE_VR0HOT_BIT) | (1ULL << FEATURE_FW_CTF_BIT) | (1ULL << FEATURE_FAN_CONTROL_BIT) | (1ULL << FEATURE_THERMAL_BIT) | (1ULL << FEATURE_GFX_SS_BIT) | (1ULL << FEATURE_OUT_OF_BAND_MONITOR_BIT) | (1ULL << FEATURE_APCC_DFLL_BIT) | (1ULL << FEATURE_RSMU_SMN_CG_BIT) | (1ULL << FEATURE_DF_CSTATE_BIT)
const BOOT_ALLOWED: u64 = (1 << 0)
    | (1 << 1)
    | (1 << 2)
    | (1 << 6)
    | (1 << 24)
    | (1 << 25)
    | (1 << 29)
    | (1 << 31)
    | (1 << 32)
    | (1 << 33)
    | (1 << 37)
    | (1 << 38)
    | (1 << 42)
    | (1 << 44)
    | (1 << 45);
/// Features whose activity would break this boot's ownership assumptions if
/// PMFW reported them without being allowed: memory/link/display DPM and
/// rail scaling (3,4,5,7,8,10,11), deep sleep (12..17), ULV (18), GFXOFF (20),
/// BACO (21), MM_DPM_PG (22) and MMHUB/ATHUB power gating (40, 41). Linux
/// never checks the running set; any other extra feature is tolerated.
// linux: (1ULL << FEATURE_DPM_UCLK_BIT) | (1ULL << FEATURE_DPM_FCLK_BIT) | (1ULL << FEATURE_DPM_SOCCLK_BIT) | (1ULL << FEATURE_DPM_LINK_BIT) | (1ULL << FEATURE_DPM_DCEFCLK_BIT) | (1ULL << FEATURE_MEM_VDDCI_SCALING_BIT) | (1ULL << FEATURE_MEM_MVDD_SCALING_BIT) | (0x3fULL << FEATURE_DS_GFXCLK_BIT) | (1ULL << FEATURE_GFX_ULV_BIT) | (1ULL << FEATURE_GFXOFF_BIT) | (1ULL << FEATURE_BACO_BIT) | (1ULL << FEATURE_MM_DPM_PG_BIT) | (1ULL << FEATURE_MMHUB_PG_BIT) | (1ULL << FEATURE_ATHUB_PG_BIT)
const BOOT_HAZARDS: u64 = (1 << 3)
    | (1 << 4)
    | (1 << 5)
    | (1 << 7)
    | (1 << 8)
    | (1 << 10)
    | (1 << 11)
    | (0x3f << 12)
    | (1 << 18)
    | (1 << 20)
    | (1 << 21)
    | (1 << 22)
    | (1 << 40)
    | (1 << 41);
// linux: (1ULL << FEATURE_DPM_GFXCLK_BIT) | (1ULL << FEATURE_PPT_BIT) | (1ULL << FEATURE_TDC_BIT) | (1ULL << FEATURE_FW_CTF_BIT) | (1ULL << FEATURE_FAN_CONTROL_BIT) | (1ULL << FEATURE_THERMAL_BIT)
const BOOT_REQUIRED: u64 = (1 << 1) | (1 << 24) | (1 << 25) | (1 << 31) | (1 << 32) | (1 << 33);
// DPM_UCLK/FCLK/SOCCLK/DCEFCLK plus board-supported memory rail scaling.
// Deep sleep, link DPM, BACO and clock/power gating stay excluded.
// linux: (1ULL << FEATURE_DPM_UCLK_BIT) | (1ULL << FEATURE_DPM_FCLK_BIT) | (1ULL << FEATURE_DPM_SOCCLK_BIT) | (1ULL << FEATURE_DPM_DCEFCLK_BIT)
const DISPLAY_REQUIRED: u64 = (1 << 3) | (1 << 4) | (1 << 5) | (1 << 8);
// linux-lit: 10=FEATURE_MEM_VDDCI_SCALING_BIT; 11=FEATURE_MEM_MVDD_SCALING_BIT
const DISPLAY_ALLOWED: u64 = DISPLAY_REQUIRED | (1 << 10) | (1 << 11);

// linux-lit: 22=FEATURE_MM_DPM_PG_BIT
const MM_DPM_PG: u64 = 1 << 22;
// linux-lit: 7=FEATURE_DPM_LINK_BIT
const DPM_LINK: u64 = 1 << 7;
// linux-lit: 21=FEATURE_BACO_BIT
const BACO: u64 = 1 << 21;
// linux-lit: 28=FEATURE_ACDC_BIT
const ACDC: u64 = 1 << 28;
/// The opt-in features `sienna_cichlid_init_allowed_features` enables at
/// SMU hw_init: deep sleep (DS_*, GFX ULV, FW_DSTATE), GFXOFF and
/// MMHUB/ATHUB power gating.
const INIT_POWER_SAVING: u64 = crate::amdgpu_navi22_power_policy::SMU_DEEP_SLEEP
    | crate::amdgpu_navi22_power_policy::SMU_GFXOFF
    | crate::amdgpu_navi22_power_policy::SMU_HUB_PG;

/// What `sienna_cichlid_init_allowed_features` reads besides the board
/// table and NARF's fixed boot mask.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Init {
    /// `pp_feature & PP_PCIE_DPM_MASK`: FEATURE_DPM_LINK.
    pub link_dpm: bool,
    /// The SMU bits of the opted-in deep sleep, GFXOFF and hub power gating
    /// (`PP_SCLK_DEEP_SLEEP_MASK`, `PP_ULV_MASK`, `PP_GFXOFF_MASK`,
    /// `AMD_PG_SUPPORT_MMHUB/ATHUB`); DS_LCLK only with ASPM
    /// (`amdgpu_device_should_use_aspm`). Other bits are ignored.
    pub power_saving: u64,
    /// `smu->dc_controlled_by_gpio`: FEATURE_ACDC.
    pub acdc: bool,
}
/// `amdgpu.rdna2_vcn_smu_pg` (on by default): allow the board's MM_DPM_PG,
/// so PMFW owns the VCN/JPEG power islands, the media start sends
/// PowerUpVcn and PowerUpJpeg and the idle gate PowerDownVcn, as Linux's
/// Navi22 configuration does (`AMD_PG_SUPPORT_VCN`/`_JPEG`). `=0` turns it
/// off.
static VCN_SMU_PG: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(true);
/// Set once from the boot options, before the SMU is configured.
pub fn set_vcn_smu_pg(enabled: bool) {
    VCN_SMU_PG.store(enabled, core::sync::atomic::Ordering::Relaxed);
}

/// Board-supported GFX DPM and autonomous power/fan/thermal protection only.
/// `allowed()` is the restricted boot mask; `cold_boot_allowed()` widens it
/// to Linux's init mask, so display DPM (UCLK/FCLK/SOCCLK/DCEFCLK) is live
/// from cold boot. Clock floors still need the later display policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BootPolicy {
    allowed: u64,
    board_features: u64,
}
impl BootPolicy {
    pub fn allowed(self) -> u64 {
        self.allowed
    }
    pub(crate) fn from_features(features: u64) -> Result<Self, Error> {
        if features & BOOT_REQUIRED != BOOT_REQUIRED {
            return Err(Error::Unsupported);
        }
        let media = if VCN_SMU_PG.load(core::sync::atomic::Ordering::Relaxed) {
            MM_DPM_PG
        } else {
            0
        };
        Ok(Self {
            allowed: features & (BOOT_ALLOWED | media),
            board_features: features,
        })
    }
    /// Linux's SMU hw_init mask: FEATURE_BACO always, link DPM, ACDC and
    /// the opted-in power-saving bits as `init` says, each only where the
    /// board's `FeaturesToRun` runs it. `EnableAllSmuFeatures` enables them
    /// before DC exists; GFXOFF stays disallowed until the GFXOFF
    /// controller sends `AllowGfxOff` (`gfx_off_req_count` starts at 1).
    pub(crate) fn with_init(self, init: Init) -> Self {
        let mut extra = BACO | (init.power_saving & INIT_POWER_SAVING);
        if init.link_dpm {
            extra |= DPM_LINK;
        }
        if init.acdc {
            extra |= ACDC;
        }
        Self {
            allowed: self.allowed | (self.board_features & extra),
            ..self
        }
    }
    pub(crate) fn validate_enabled(self, enabled: u64) -> bool {
        enabled & BOOT_REQUIRED == BOOT_REQUIRED && enabled & !self.allowed & BOOT_HAZARDS == 0
    }
    /// Linux's init allowed mask (`sienna_cichlid_get_allowed_feature_mask`,
    /// sent by `smu_feature_set_allowed_mask` in `smu_smc_hw_setup`): the
    /// boot mask plus the board-supported display DPM bits (UCLK/FCLK/
    /// SOCCLK/DCEFCLK + memory rail scaling) that Linux enables at init, so
    /// UCLK DPM is live from cold boot instead of waiting for the first
    /// modeset. The display transition only verifies the display bits run
    /// (`display_allowed`) and keeps its later authority over floors.
    pub(crate) fn cold_boot_allowed(self) -> u64 {
        self.allowed | (self.board_features & DISPLAY_ALLOWED)
    }
    /// `validate_enabled` against the cold-boot mask, via the single
    /// validator with the allowed set widened to what cold boot sent.
    pub(crate) fn validate_cold_boot(self, enabled: u64) -> bool {
        BootPolicy {
            allowed: self.cold_boot_allowed(),
            ..self
        }
        .validate_enabled(enabled)
    }
    /// The board table's `FeaturesToRun`: what PMFW runs of an allowed mask.
    pub(crate) fn board_features(self) -> u64 {
        self.board_features
    }
    pub(crate) fn display_allowed(self) -> Result<u64, Error> {
        if self.board_features & DISPLAY_REQUIRED != DISPLAY_REQUIRED {
            return Err(Error::Unsupported);
        }
        Ok(self.allowed | (self.board_features & DISPLAY_ALLOWED))
    }
    pub(crate) fn validate_display(self, enabled: u64) -> bool {
        let required = BOOT_REQUIRED | DISPLAY_REQUIRED;
        self.display_allowed().is_ok_and(|allowed| {
            enabled & required == required && enabled & !allowed & BOOT_HAZARDS == 0
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Unsupported,
    Invalid,
    MissingVbios,
    MissingTable,
    Allocation,
    Authority,
    Firmware(smu::Error),
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Identity {
    pub revision: u8,
    pub subsystem_vendor: u16,
    pub subsystem_device: u16,
}
struct ReadIdentity<'a>(&'a BusDevice);
impl CapOp<BusDeviceCap, Write> for ReadIdentity<'_> {
    type Output = Result<Identity, Error>;
    fn execute(self, cap: &Cap<BusDeviceCap, Write>) -> Result<Self::Output, CapError> {
        Ok((|| {
            let read = |offset| {
                narf_bus::pci::read_config32(cap, self.0, offset).map_err(|_| Error::Authority)
            };
            // linux: n/a (PCI id 1002:73df, pdev->device check in sienna_cichlid_patch_pptable_quirk)
            let pci = read(0)?;
            if crate::amdgpu_rdna2::for_pci_id(pci as u16, (pci >> 16) as u16).is_none() {
                return Err(Error::Unsupported);
            }
            let revision = read(8)?;
            let subsystem = read(0x2c)?;
            if revision == u32::MAX || subsystem == u32::MAX {
                return Err(Error::Invalid);
            }
            Ok(Identity {
                revision: revision as u8,
                subsystem_vendor: subsystem as u16,
                subsystem_device: (subsystem >> 16) as u16,
            })
        })())
    }
}
impl Identity {
    pub(crate) fn read(device: &BusDevice, cap: &Cap<BusDeviceCap, Write>) -> Result<Self, Error> {
        cap.invoke(ReadIdentity(device))
            .map_err(|_| Error::Authority)?
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    Vbios,
    SmcFirmware,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Info {
    pub source: Source,
    pub table_id: u32,
    pub platform_caps: u32,
    pub thermal_controller: u8,
    pub software_shutdown_celsius: u16,
    pub oem_quirk: bool,
    /// The overdrive minimum power percentage from the outer powerplay
    /// table, when the board supports PPT overdrive; `None` otherwise.
    /// `Limits::ppt_range` turns it into the `power1_cap` minimum.
    pub od_power_min_percent: Option<u32>,
    /// The PCI revision (`pdev->revision`), for SKU quirks.
    pub revision: u8,
    /// FirmwareInfo `bios_scratch_reg_startaddr`
    /// (`adev->bios_scratch_reg_offset`, a dword index).
    pub scratch_base: u32,
}
/// Immutable board configuration. Bytes can be inspected but not modified;
/// only this module constructs the image accepted by the SMU upload path.
#[derive(Debug)]
pub struct Prepared {
    pub(crate) profile: &'static crate::amdgpu_rdna2::Profile,
    bytes: Vec<u8>,
    info: Info,
}
impl Prepared {
    pub fn new(vbios: &Vbios, firmware: &smu::Firmware, identity: Identity) -> Result<Self, Error> {
        let profile = firmware.profile();
        let image = firmware.image().map_err(Error::Firmware)?;
        prepare_for(
            vbios.bytes(),
            |id| image.powerplay_for(id),
            identity,
            profile,
        )
    }
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
    pub fn info(&self) -> Info {
        self.info
    }
    /// Validate a restricted cold-boot policy before hardware is claimed.
    /// The table's own feature bits remain an upper bound on driver policy.
    pub fn boot_policy(&self) -> Result<BootPolicy, Error> {
        boot_policy(&self.bytes)
    }
    /// The table's two link levels: `PcieGenSpeed` (0..3 = Gen1..Gen4) and
    /// `PcieLaneCount` (1..7 = x1..x32), as
    /// `sienna_cichlid_update_pcie_parameters` reads them.
    pub(crate) fn pcie_levels(&self) -> ([u8; 2], [u8; 2]) {
        pcie_levels(&self.bytes)
    }
}
// linux-lit: 980=offsetof(PPTable_t, PcieGenSpeed); 982=offsetof(PPTable_t, PcieLaneCount)
const PCIE_GEN_SPEED: usize = 980;
const PCIE_LANE_COUNT: usize = 982;
fn pcie_levels(bytes: &[u8]) -> ([u8; 2], [u8; 2]) {
    let pair = |at: usize| [bytes[at], bytes[at + 1]];
    (pair(PCIE_GEN_SPEED), pair(PCIE_LANE_COUNT))
}
fn boot_policy(bytes: &[u8]) -> Result<BootPolicy, Error> {
    // linux-lit: 4=offsetof(PPTable_t, FeaturesToRun); 12=offsetof(PPTable_t, FeaturesToRun) + 8
    let features = u64::from_le_bytes(bytes.get(4..12).ok_or(Error::Invalid)?.try_into().unwrap());
    BootPolicy::from_features(features)
}
fn u16_at(bytes: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes(bytes[offset..offset + 2].try_into().unwrap())
}
fn u32_at(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap())
}
#[cfg(feature = "kernel-test")]
fn validate_table(table: &[u8]) -> Result<(), Error> {
    validate_table_for(table, &crate::amdgpu_rdna2::NAVI22)
}
fn validate_table_for(table: &[u8], profile: &crate::amdgpu_rdna2::Profile) -> Result<(), Error> {
    let layout = profile
        .power_table_layout(
            table
                .len()
                .checked_sub(DRIVER_BYTES)
                .ok_or(Error::Invalid)?,
        )
        .ok_or(Error::Unsupported)?;
    let (revision, format, bytes) = (layout.format_revision, layout.format_id, layout.smc_bytes);
    // linux-lit: 0=offsetof(struct atom_common_table_header, structuresize)
    if table.len() != DRIVER_BYTES + bytes || usize::from(u16_at(table, 0)) != DRIVER_BYTES + bytes
    {
        return Err(Error::Invalid);
    }
    let smc_version = u32_at(table, DRIVER_BYTES);
    let known_version = match profile.asic {
        "navi21" => matches!(smc_version, 1 | 7),
        "navi22" => matches!(smc_version, 1 | 6),
        "navi23" => smc_version == 6,
        "navi24" => smc_version == 3,
        _ => false,
    };
    // linux: n/a (smu_11_0_7_powerplay_table: format_revision @2, table_size @5, format_id @15, probe-verified)
    if table[2..5] != [revision, 0, 2] || u16_at(table, 15) != format || !known_version {
        return Err(Error::Unsupported);
    }
    // linux: n/a (smu_11_0_7_powerplay_table.table_size at byte 5, probe-verified; header not in checker sets)
    if usize::from(u16_at(table, 5)) != DRIVER_BYTES {
        return Err(Error::Invalid);
    }
    Ok(())
}
#[cfg(feature = "kernel-test")]
fn prepare(
    vbios: &[u8],
    firmware_table: Option<&[u8]>,
    identity: Identity,
) -> Result<Prepared, Error> {
    prepare_for(
        vbios,
        |_| firmware_table,
        identity,
        &crate::amdgpu_rdna2::NAVI22,
    )
}
fn prepare_for<'a>(
    vbios: &[u8],
    firmware_table: impl FnOnce(u32) -> Option<&'a [u8]>,
    identity: Identity,
    profile: &'static crate::amdgpu_rdna2::Profile,
) -> Result<Prepared, Error> {
    let header = atombios::header::parse_rom_header(vbios).map_err(|_| Error::Invalid)?;
    let tables =
        atombios::tables::MasterDataTable::parse(vbios, &header).map_err(|_| Error::Invalid)?;
    if (tables.format_revision, tables.content_revision) != (2, 1) {
        return Err(Error::Unsupported);
    }
    // linux-lit: 4=offsetof(struct atom_master_list_of_data_tables_v2_1, firmwareinfo) / 2
    let fw_info = tables.table_slice(4).ok_or(Error::MissingTable)?;
    if fw_info.len() < 64 {
        return Err(Error::Invalid);
    }
    // linux-lit: 2=offsetof(struct atom_common_table_header, format_revision); 3=offsetof(struct atom_common_table_header, content_revision)
    if !matches!((fw_info[2], fw_info[3]), (3, 3) | (3, 4) | (3, 5)) {
        return Err(Error::Unsupported);
    }
    // linux-lit: 60=offsetof(struct atom_firmware_info_v3_4, pplib_pptable_id)
    let table_id = u32_at(fw_info, 60);
    // linux-lit: 24=offsetof(struct atom_firmware_info_v3_4, bios_scratch_reg_startaddr)
    let scratch_base = u32_at(fw_info, 24);
    // SMC v2.0 contains one table; v2.1 selects the matching directory ID.
    // No fallback to the other source is allowed after the board selected one.
    let (source, table) = if table_id == 0 {
        (
            Source::Vbios,
            // linux-lit: 15=offsetof(struct atom_master_list_of_data_tables_v2_1, powerplayinfo) / 2
            tables.table_slice(15).ok_or(Error::MissingTable)?,
        )
    } else {
        (
            Source::SmcFirmware,
            firmware_table(table_id).ok_or(Error::MissingTable)?,
        )
    };
    validate_table_for(table, profile)?;
    // linux-lit: 2=offsetof(struct atom_master_list_of_data_tables_v2_1, smc_dpm_info) / 2
    let board = tables.table_slice(2).ok_or(Error::MissingTable)?;
    // linux-lit: 296=sizeof(struct atom_smc_dpm_info_v4_9)
    if board.len() != 296 {
        return Err(Error::Invalid);
    }
    if board[2..4] != [4, 9] {
        return Err(Error::Unsupported);
    }
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(table.len() - DRIVER_BYTES)
        .map_err(|_| Error::Allocation)?;
    bytes.extend_from_slice(&table[DRIVER_BYTES..]);
    // Linux smu_memcpy_trailing: all 292 board bytes, including the repurposed
    // tail for UMC flags / UCLK spread percentages. Keep GamingClk and the
    // final 32 bytes of SMU-private MmHubPadding from the selected SKU table.
    let layout = profile
        .power_table_layout(bytes.len())
        .ok_or(Error::Unsupported)?;
    let (board_start, board_end) = (layout.board_start, layout.board_end);
    // linux-lit: 4=offsetof(struct atom_smc_dpm_info_v4_9, I2cControllers)
    bytes[board_start..board_end].copy_from_slice(&board[4..]);
    // linux: n/a (literal revision 0xC3 / vendor 0x1043 in sienna_cichlid_ppt.c:sienna_cichlid_patch_pptable_quirk)
    let oem_quirk = profile == &crate::amdgpu_rdna2::NAVI22
        && identity.revision == 0xc3
        && identity.subsystem_vendor == 0x1043
        && matches!(identity.subsystem_device, 0x16c2 | 0x133c);
    if oem_quirk {
        if identity.subsystem_device == 0x16c2 {
            // linux: n/a (literal BoardReserved[0] = 1387 in sienna_cichlid_ppt.c:sienna_cichlid_patch_pptable_quirk)
            bytes[BOARD_RESERVED..BOARD_RESERVED + 4].copy_from_slice(&1387u32.to_le_bytes());
        }
        // linux-lit: 32=NUM_GFXCLK_DPM_LEVELS * sizeof(uint16_t)
        for clock in bytes[GFX_CLOCKS..GFX_CLOCKS + 32].chunks_exact_mut(2) {
            // linux: n/a (literal 2500 MHz cap in sienna_cichlid_ppt.c:sienna_cichlid_patch_pptable_quirk)
            let value = u16::from_le_bytes(clock.try_into().unwrap()).min(2500);
            clock.copy_from_slice(&value.to_le_bytes());
        }
    }
    Ok(Prepared {
        profile,
        bytes,
        info: Info {
            source,
            table_id,
            // linux: n/a (smu_11_0_7_powerplay_table.platform_caps at byte 17, probe-verified; header not in checker sets)
            platform_caps: u32_at(table, 17),
            // linux: n/a (smu_11_0_7_powerplay_table.thermal_controller_type at byte 21, probe-verified; header not in checker sets)
            thermal_controller: table[21],
            // linux: n/a (smu_11_0_7_powerplay_table.software_shutdown_temp at byte 28, probe-verified; header not in checker sets)
            software_shutdown_celsius: u16_at(table, 28),
            // linux: n/a (smu_11_0_7_overdrive_table.cap[ODCAP_POWER_LIMIT] at
            // byte 197, min[ODSETTING_POWERPERCENTAGE] at byte 514)
            od_power_min_percent: crate::amdgpu_smu_navi22_telemetry::overdrive_ppt_min_percent(
                table,
            ),
            oem_quirk,
            revision: identity.revision,
            scratch_base,
        },
    })
}

#[cfg(feature = "kernel-test")]
#[path = "amdgpu_power_navi22_tests.rs"]
pub(crate) mod tests;
