// SPDX-License-Identifier: GPL-2.0-only OR BSD-3-Clause
// SPDX-FileCopyrightText: NARF contributors

// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.
//! BIOS platform tables for both op-modes, following Linux
//! `fw/regulatory.c` (the `GET_BIOS_TABLE` UEFI-first/ACPI-fallback
//! dispatcher and DMI approval lists), `fw/acpi.c` and `fw/uefi.c`.
//!
//! [`acquire`] reproduces `iwl_mld_get_bios_tables` (Bz/Sc) or
//! `iwl_mvm_get_bios_tables` (AX200/AX201/AX210) plus the later per-command
//! reads (DSM, WBEM, TAS, WRDD, SPLC) and the transport-configuration reads
//! (ECKV, DSBR, STEP). BIOS tables are authoritative inputs, as in Linux:
//! an absent or invalid table publishes nothing and leaves the firmware's
//! own limits in force. No value is invented here.
use super::mld_power::{Geo, InputStatus, Inputs, Ppag, Sar};
#[cfg(feature = "module")]
use crate::iwlwifi::module::kernel::*;
use alloc::vec::Vec;
use narf_aml::Value;
#[cfg(feature = "builtin")]
use narf_console::klog as bios_log;
#[cfg(feature = "module")]
macro_rules! bios_log {
    ($($args:tt)*) => {{
        use core::fmt::Write;
        let _ = writeln!(narf_console::Writer, $($args)*);
    }};
}

/// Linux `enum bios_source` (`BIOS_SOURCE_NONE` is0).
pub(super) const SOURCE_ACPI: u8 = 1;
pub(super) const SOURCE_UEFI: u8 = 2;

/// Linux `ACPI_*_METHOD` endpoint objects.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Method {
    Wrds,
    Ewrd,
    Wgds,
    Ppag,
    Wtas,
    Wrdd,
    Splc,
    Eckv,
    Wbem,
    Dsbr,
    Glai,
    Wpfc,
}

/// Linux `fw/uefi.c` vendor GUIDs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Guid {
    /// `IWL_EFI_WIFI_GUID` 92daaf2f-c02b-455b-b2ec-f5a3594f4aea.
    Wifi,
    /// `IWL_EFI_WIFI_BT_GUID` e65d8884-d4af-4b20-8d03-772ecc3da531.
    WifiBt,
}

/// Linux `fw/uefi.h` `IWL_UEFI_*_NAME` variable names.
pub(super) mod name {
    pub const SGOM: &str = "UefiCnvWlanSarGeoOffsetMapping";
    pub const STEP: &str = "UefiCnvCommonSTEP";
    pub const UATS: &str = "CnvUefiWlanUATS";
    pub const WRDS: &str = "UefiCnvWlanWRDS";
    pub const EWRD: &str = "UefiCnvWlanEWRD";
    pub const WGDS: &str = "UefiCnvWlanWGDS";
    pub const PPAG: &str = "UefiCnvWlanPPAG";
    pub const WTAS: &str = "UefiCnvWlanWTAS";
    pub const SPLC: &str = "UefiCnvWlanSPLC";
    pub const WRDD: &str = "UefiCnvWlanWRDD";
    pub const ECKV: &str = "UefiCnvCommonECKV";
    pub const DSM: &str = "UefiCnvWlanGeneralCfg";
    pub const WBEM: &str = "UefiCnvWlanWBEM";
    pub const PUNCTURING: &str = "UefiCnvWlanPuncturing";
    pub const DSBR: &str = "UefiCnvCommonDSBR";
    pub const WPFC: &str = "WPFC";
    pub const UNEB: &str = "CnvUefiWlanUNEB";
}

/// The platform firmware the tables come from. Every call is a real
/// firmware operation under the caller's current authority; an `Err`
/// keeps a lookup failure distinct from an absent object.
pub(super) trait Platform {
    /// The exact endpoint's ACPI object (`iwl_acpi_get_object`).
    fn acpi(&mut self, method: Method) -> Result<Option<Value>, InputStatus>;
    /// The exact endpoint's `_DSM` with the Intel Wi-Fi GUID, revision0.
    fn dsm(&mut self, function: u8) -> Result<Option<Value>, InputStatus>;
    /// A UEFI variable body; `None` for any GetVariable failure, which
    /// Linux's `iwl_uefi_get_variable` reports uniformly as an error.
    fn uefi(&mut self, name: &'static str, guid: Guid) -> Option<Vec<u8>>;
}

/// Device facts the Linux readers branch on.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct Profile {
    /// `mld/` op-mode (Bz/Sc); otherwise `mvm/` (AX200/AX201/AX210).
    pub mld: bool,
    /// `device_family >= IWL_DEVICE_FAMILY_AX210`.
    pub ax210: bool,
    /// `device_family >= IWL_DEVICE_FAMILY_BZ`.
    pub bz: bool,
    /// `trans->mac_cfg->integrated`.
    pub integrated: bool,
    /// `iwl_sar_geo_support` for this firmware.
    pub geo_support: bool,
    /// SMBIOS system and board vendor strings for the DMI allowlists.
    pub dmi: Dmi,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct Dmi {
    pub ppag: bool,
    pub tas: bool,
}

/// `struct iwl_tas_data` plus the reader's enabled result.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct Tas {
    pub source: u8,
    pub revision: u8,
    pub selection: u32,
    pub block: Vec<u16>,
    /// `tas_selection & IWL_WTAS_ENABLED_MSK` (the readers' return value).
    pub enabled: bool,
}

/// A `bios_value_u32`-style table value with its header facts.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct BiosValue {
    pub source: u8,
    pub revision: u8,
    pub value: u32,
}

/// Linux `DSM_FUNC_NUM_FUNCS`.
pub(super) const DSM_FUNCS: usize = 15;

/// The DSM cache after Linux's first `iwl_bios_get_dsm` call.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct Dsm {
    pub source: u8,
    pub revision: u8,
    /// Each function's value when its valid bit is set.
    pub values: [Option<u32>; DSM_FUNCS],
}
impl Dsm {
    pub fn get(&self, function: usize) -> Option<u32> {
        self.values.get(function).copied().flatten()
    }
}

/// `fwrt->ap_type_cmd` (UATS map and UNEB UNII-9 map, 26x13 each).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct ApType {
    pub map: Vec<u8>,
    pub unii9: Vec<u8>,
}

/// UATS/SGOM/UNEB map size (`IWL_UATS_MAP_SIZE - 1`).
pub(super) const MAP_BYTES: usize = 338;

/// Every table beyond WRDS/EWRD/WGDS/PPAG.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct Extra {
    /// GLAI `uefi_tables_lock_status`; UEFI tables are read only above0.
    pub uefi_lock: u8,
    /// `iwl_is_tas_approved`.
    pub tas_approved: bool,
    /// `None` when `iwl_bios_get_tas_table` failed (ret < 0).
    pub tas: Option<Tas>,
    pub dsm: Dsm,
    pub wbem: Option<BiosValue>,
    /// UEFI-only `fwrt->bios_puncturing` (MLD).
    pub puncturing: Option<BiosValue>,
    /// Sanitized `fwrt->sgom_table.offset_map` when `sgom_enabled`.
    pub sgom: Option<Vec<u8>>,
    pub ap_type: Option<ApType>,
    pub phy_filters: Option<[u32; 4]>,
    pub eckv: Option<u32>,
    pub dsbr: Option<u32>,
    /// `dflt_pwr_limit` (0 when unavailable, as Linux initializes it).
    pub splc: u64,
    /// WRDD MCC; Linux accepts only China.
    pub mcc: Option<[u8; 2]>,
    /// STEP `mbx_addr_0_step`/`mbx_addr_1_step`.
    pub step: Option<[u32; 2]>,
}

/// `BIOS_MCC_CHINA`.
const MCC_CHINA: u64 = 0x434e;

fn int(value: &Value) -> Option<u64> {
    match value {
        Value::Integer(value) => Some(*value),
        _ => None,
    }
}

/// `iwl_acpi_get_wifi_pkg_range`: the table revision (element0) and the
/// first Wi-Fi domain (7) package with `min..=max` elements.
fn wifi_pkg(data: &Value, min: usize, max: usize) -> Option<(u64, &[Value])> {
    let Value::Package(entries) = data else {
        return None;
    };
    if entries.len() < 2 {
        return None;
    }
    let revision = int(&entries[0])?;
    entries[1..].iter().find_map(|entry| match entry {
        Value::Package(fields)
            if (min..=max).contains(&fields.len()) && fields[0] == Value::Integer(7) =>
        {
            Some((revision, fields.as_slice()))
        }
        _ => None,
    })
}

fn le32(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap())
}

/// A two-element ACPI table (domain + one integer) of exactly `revision`.
fn acpi_value(platform: &mut impl Platform, method: Method, revision: u64) -> Option<u64> {
    let data = platform.acpi(method).ok()??;
    let (found, fields) = wifi_pkg(&data, 2, 2)?;
    if found != revision {
        return None;
    }
    int(&fields[1])
}

/// A `{u8 revision; u32 value}` UEFI variable of exactly `revision`.
fn uefi_value(
    platform: &mut impl Platform,
    name: &'static str,
    guid: Guid,
    revision: u8,
) -> Option<u32> {
    let bytes = platform.uefi(name, guid)?;
    (bytes.len() >= 5 && bytes[0] == revision).then(|| le32(&bytes, 1))
}

/// The acquisition state: `fwrt` while the Linux readers run.
struct Reader<'a, P: Platform> {
    platform: &'a mut P,
    lock: u8,
}

impl<P: Platform> Reader<'_, P> {
    fn locked(&self) -> bool {
        // `uefi_tables_lock_status > UEFI_WIFI_GUID_UNLOCKED`
        self.lock > 0
    }
    /// `GET_BIOS_TABLE` for the four profile tables: UEFI first when
    /// locked, then ACPI; the ACPI result decides the reported status.
    fn table<T>(
        &mut self,
        uefi: &'static str,
        method: Method,
        from_uefi: impl FnOnce(&[u8]) -> Result<T, &'static str>,
        from_acpi: impl FnOnce(&Value) -> Result<T, &'static str>,
    ) -> (Option<T>, InputStatus) {
        if self.locked() {
            if let Some(Ok(value)) = self.platform.uefi(uefi, Guid::Wifi).map(|b| from_uefi(&b)) {
                return (Some(value), InputStatus::Present);
            }
        }
        match self.platform.acpi(method) {
            Ok(Some(value)) => match from_acpi(&value) {
                Ok(value) => (Some(value), InputStatus::Present),
                Err(_) => (None, InputStatus::Invalid),
            },
            Ok(None) => (None, InputStatus::Absent),
            Err(error) => (None, error),
        }
    }

    /// `iwl_acpi_get_guid_lock_status`.
    fn glai(&mut self) {
        if let Some(value) = acpi_value(self.platform, Method::Glai, 0) {
            if value <= 2 {
                self.lock = value as u8;
            }
        }
    }

    /// `iwl_bios_get_tas_table`.
    fn tas(&mut self) -> Option<Tas> {
        if self.locked() {
            if let Some(tas) = self
                .platform
                .uefi(name::WTAS, Guid::Wifi)
                .and_then(|b| uefi_tas(&b))
            {
                return Some(tas);
            }
        }
        let data = self.platform.acpi(Method::Wtas).ok()??;
        acpi_tas(&data)
    }

    /// `iwl_bios_get_dsm` cache load: `iwl_uefi_load_dsm_values` when
    /// locked, else (or on its failure) `iwl_acpi_load_dsm_values`.
    fn dsm(&mut self) -> Dsm {
        if self.locked() {
            if let Some(dsm) = self
                .platform
                .uefi(name::DSM, Guid::Wifi)
                .and_then(|b| uefi_dsm(&b))
            {
                return dsm;
            }
        }
        acpi_dsm(self.platform).unwrap_or_default()
    }

    /// A `GET_BIOS_TABLE` scalar: UEFI `{revision, u32}` first when
    /// locked, then the two-element ACPI table.
    fn scalar(
        &mut self,
        uefi: &'static str,
        guid: Guid,
        uefi_revision: u8,
        method: Method,
        acpi_revision: u64,
    ) -> Option<(u8, u8, u64)> {
        if self.locked() {
            if let Some(value) = uefi_value(self.platform, uefi, guid, uefi_revision) {
                return Some((SOURCE_UEFI, uefi_revision, u64::from(value)));
            }
        }
        acpi_value(self.platform, method, acpi_revision)
            .map(|value| (SOURCE_ACPI, acpi_revision as u8, value))
    }

    /// `iwl_bios_get_wbem`: both sources mask the value to bits0..1.
    fn wbem(&mut self) -> Option<BiosValue> {
        self.scalar(name::WBEM, Guid::Wifi, 0, Method::Wbem, 0)
            .map(|(source, revision, value)| BiosValue {
                source,
                revision,
                value: value as u32 & 3,
            })
    }

    /// `iwl_bios_get_mcc`: only China is accepted from WRDD.
    fn mcc(&mut self) -> Option<[u8; 2]> {
        let (_, _, value) = self.scalar(name::WRDD, Guid::Wifi, 0, Method::Wrdd, 0)?;
        (value == MCC_CHINA).then_some([(value >> 8) as u8, value as u8])
    }

    /// `iwl_bios_get_pwr_limit`. Linux's ACPI SPLC reader compares the
    /// limit itself against `ACPI_TYPE_INTEGER` (1); that check is kept.
    fn splc(&mut self) -> u64 {
        if self.locked() {
            if let Some(value) = uefi_value(self.platform, name::SPLC, Guid::Wifi, 0) {
                return u64::from(value);
            }
        }
        match acpi_value(self.platform, Method::Splc, 0) {
            Some(1) => 1,
            _ => 0,
        }
    }

    fn eckv(&mut self) -> Option<u32> {
        self.scalar(name::ECKV, Guid::WifiBt, 0, Method::Eckv, 0)
            .map(|(_, _, value)| value as u32)
    }

    fn dsbr(&mut self) -> Option<u32> {
        self.scalar(name::DSBR, Guid::WifiBt, 1, Method::Dsbr, 1)
            .map(|(_, _, value)| value as u32)
    }

    /// `iwl_bios_get_phy_filters` (MLD) or `iwl_acpi_get_phy_filters`
    /// (MVM reads only ACPI).
    fn phy_filters(&mut self, uefi: bool) -> Option<[u32; 4]> {
        if uefi && self.locked() {
            if let Some(bytes) = self.platform.uefi(name::WPFC, Guid::Wifi) {
                if bytes.len() >= 17 && bytes[0] == 0 {
                    return Some(core::array::from_fn(|i| le32(&bytes, 1 + 4 * i)));
                }
            }
        }
        let data = self.platform.acpi(Method::Wpfc).ok()??;
        let (revision, fields) = wifi_pkg(&data, 5, 5)?;
        if revision != 0 {
            return None;
        }
        let mut out = [0; 4];
        for (value, field) in out.iter_mut().zip(&fields[1..]) {
            *value = int(field)? as u32;
        }
        Some(out)
    }

    /// `iwl_uefi_get_sgom_table`: needs geographic SAR; group nibbles
    /// beyond the valid profile count become profile0.
    fn sgom(&mut self, geo: Option<&Geo>) -> Option<Vec<u8>> {
        let profiles = geo?.count();
        let bytes = self.platform.uefi(name::SGOM, Guid::Wifi)?;
        if bytes.len() < 1 + MAP_BYTES || bytes[0] != 1 {
            return None;
        }
        Some(
            bytes[1..1 + MAP_BYTES]
                .iter()
                .map(|value| {
                    let (high, low) = (value >> 4, value & 0xf);
                    let high = if high > profiles { 0 } else { high };
                    let low = if low > profiles { 0 } else { low };
                    (high << 4) | low
                })
                .collect(),
        )
    }

    /// `iwl_uefi_get_uats_table` / `iwl_uefi_get_uneb_table`.
    fn map(&mut self, variable: &'static str) -> Option<Vec<u8>> {
        let bytes = self.platform.uefi(variable, Guid::Wifi)?;
        (bytes.len() > MAP_BYTES && bytes[0] == 1).then(|| bytes[1..1 + MAP_BYTES].to_vec())
    }

    /// `iwl_uefi_get_puncturing`.
    fn puncturing(&mut self) -> Option<BiosValue> {
        uefi_value(self.platform, name::PUNCTURING, Guid::Wifi, 0).map(|value| BiosValue {
            source: SOURCE_UEFI,
            revision: 0,
            value,
        })
    }

    /// `iwl_uefi_get_step_table` (AX210 and later).
    fn step(&mut self) -> Option<[u32; 2]> {
        let bytes = self.platform.uefi(name::STEP, Guid::WifiBt)?;
        if bytes.len() < 6 || bytes[0] != 1 {
            return None;
        }
        Some([
            u32::from(bytes[0])
                | u32::from(bytes[2]) << 8
                | u32::from(bytes[3]) << 16
                | u32::from(bytes[4]) << 24,
            u32::from(bytes[5]),
        ])
    }
}

/// `iwl_acpi_get_tas_table`: revision0..=2, at most 16 blocked MCCs.
pub(super) fn acpi_tas(data: &Value) -> Option<Tas> {
    let (revision, fields) = wifi_pkg(data, 19, 19)?;
    if revision > 2 {
        return None;
    }
    let selection = int(&fields[1])? as u32;
    let size = int(&fields[2])?;
    if size > 16 {
        return None;
    }
    let block = fields[3..3 + size as usize]
        .iter()
        .map(|field| int(field).map(|mcc| mcc as u16))
        .collect::<Option<Vec<_>>>()?;
    Some(Tas {
        source: SOURCE_ACPI,
        revision: revision as u8,
        selection,
        block,
        enabled: selection & 1 != 0,
    })
}

/// `iwl_uefi_get_tas_table`: `struct uefi_cnv_var_wtas`, revision1..=2.
pub(super) fn uefi_tas(bytes: &[u8]) -> Option<Tas> {
    if bytes.len() < 38 || !(1..=2).contains(&bytes[0]) || bytes[5] > 16 {
        return None;
    }
    let selection = le32(bytes, 1);
    Some(Tas {
        source: SOURCE_UEFI,
        revision: bytes[0],
        selection,
        block: (0..usize::from(bytes[5]))
            .map(|i| u16::from_le_bytes([bytes[6 + 2 * i], bytes[7 + 2 * i]]))
            .collect(),
        enabled: selection & 1 != 0,
    })
}

/// `acpi_dsm_size`: u8 for functions1/2, nothing for5, else u32.
fn dsm_size(function: usize) -> usize {
    match function {
        1 | 2 => 1,
        5 => 0,
        _ => 4,
    }
}

/// `iwl_acpi_get_dsm_integer`: an integer, or a little-endian buffer
/// read up to the expected size.
fn dsm_integer(value: &Value, size: usize) -> Option<u64> {
    match value {
        Value::Integer(value) => Some(*value),
        Value::Buffer(bytes) => {
            let mut le = [0; 8];
            let n = size.min(bytes.len());
            le[..n].copy_from_slice(&bytes[..n]);
            Some(u64::from_le_bytes(le))
        }
        _ => None,
    }
}

/// `iwl_acpi_load_dsm_values`: function0's bitmap selects the functions
/// read; Linux keeps an out-of-range value truncated to u32.
fn acpi_dsm(platform: &mut impl Platform) -> Option<Dsm> {
    let query = dsm_integer(&platform.dsm(0).ok()??, 4)? as u32;
    let mut dsm = Dsm {
        source: SOURCE_ACPI,
        revision: 0,
        values: [None; DSM_FUNCS],
    };
    dsm.values[0] = Some(query);
    for function in 1..DSM_FUNCS {
        if query & (1 << function) == 0 || dsm_size(function) == 0 {
            continue;
        }
        let Some(Some(value)) = platform.dsm(function as u8).ok() else {
            continue;
        };
        if let Some(value) = dsm_integer(&value, dsm_size(function)) {
            dsm.values[function] = Some(value as u32);
        }
    }
    Some(dsm)
}

/// `iwl_uefi_load_dsm_values`: `struct uefi_cnv_var_general_cfg`,
/// revision4; function0 is always valid.
pub(super) fn uefi_dsm(bytes: &[u8]) -> Option<Dsm> {
    if bytes.len() < 1 + 32 * 4 || bytes[0] != 4 {
        return None;
    }
    let valid = le32(bytes, 1) | 1;
    let mut dsm = Dsm {
        source: SOURCE_UEFI,
        revision: 4,
        values: [None; DSM_FUNCS],
    };
    for (function, value) in dsm.values.iter_mut().enumerate() {
        // `iwl_uefi_get_dsm` refuses function5 regardless of the bitmap.
        if valid & (1 << function) != 0 && function != 5 {
            *value = Some(le32(bytes, 1 + 4 * function));
        }
    }
    Some(dsm)
}

/// `iwl_is_ppag_approved` / `iwl_is_tas_approved` DMI lists (substring
/// matches of the SMBIOS system and board vendors).
pub(super) fn dmi(system: &[u8], board: &[u8]) -> Dmi {
    let contains = |bytes: &[u8], text: &[u8]| bytes.windows(text.len()).any(|part| part == text);
    let any = |bytes: &[u8], list: &[&[u8]]| list.iter().any(|text| contains(bytes, text));
    Dmi {
        ppag: super::mld_power::ppag_approved(system, board),
        tas: any(
            system,
            &[
                b"HP",
                b"SAMSUNG ELECTRONICS CO., LTD",
                b"LENOVO",
                b"Dell Inc.",
                b"Microsoft Corporation",
                b"Acer",
                b"ASUSTeK COMPUTER INC.",
                b"ASUS",
                b"Micro-Star International Co., Ltd.",
                b"HONOR",
            ],
        ) || contains(system, b"Google") && contains(board, b"HP"),
    }
}

/// `iwl_sar_geo_support`: ucode serial (low byte) >= 38, or the two old
/// serials Linux names; the 3160/7265D exceptions are outside NARF's
/// families.
pub(super) fn geo_support(ucode_version: u32) -> bool {
    matches!(ucode_version & 0xff, 17 | 29 | 38..=0xff)
}

/// `iwl_bios_get_pwr_limit` alone, as the thermal owner reads it for the
/// cTDP budget (`iwl_m{vm,ld}_ctdp_get_max_budget`).
pub(super) fn pwr_limit(platform: &mut impl Platform) -> u64 {
    let mut reader = Reader { platform, lock: 0 };
    reader.glai();
    reader.splc()
}

/// `IWL_DSBR_FW_MODIFIED_URM_MASK`, `IWL_DSBR_PERMANENT_URM_MASK`.
const DSBR_FW_MODIFIED_URM: u32 = 1 << 8;
const DSBR_PERMANENT_URM: u32 = 1 << 9;

pub(super) use super::boot_context::BootConfig;

/// The BIOS boot configuration after the UEFI lock check, which
/// `iwl_m{vm,ld}_get_bios_tables` reads first at op-mode start.
pub(super) fn boot_config(platform: &mut impl Platform, profile: Profile) -> BootConfig {
    let mut reader = Reader { platform, lock: 0 };
    reader.glai();
    let mut config = BootConfig::default();
    if profile.mld {
        config.phy_filters = reader.phy_filters(true).unwrap_or_default();
    }
    if profile.integrated && profile.bz {
        // iwl_bios_get_dsbr failing leaves dsbr 0.
        let dsbr = reader.dsbr().unwrap_or(0);
        config.urm_fw_dependent = dsbr & DSBR_FW_MODIFIED_URM != 0;
        config.urm_permanent = dsbr & DSBR_PERMANENT_URM != 0;
    }
    if profile.ax210 {
        if let Some(step) = reader.step() {
            config.step = step;
        }
    }
    if profile.mld {
        config.ext_32khz = reader.eckv().is_some_and(|value| value != 0);
    }
    config
}

/// `iwl_bios_get_eckv` alone (after the UEFI lock check): a valid external
/// 32K clock (`mvm->ext_clock_valid`).
pub(super) fn eckv_valid(platform: &mut impl Platform) -> bool {
    let mut reader = Reader { platform, lock: 0 };
    reader.glai();
    reader.eckv().is_some_and(|value| value != 0)
}

/// Read every table in the op-mode's Linux order.
pub(super) fn acquire(platform: &mut impl Platform, profile: Profile) -> Inputs {
    let mut reader = Reader { platform, lock: 0 };
    reader.glai();
    let (ppag, ppag_status) = reader.table(name::PPAG, Method::Ppag, Ppag::uefi, Ppag::acpi);
    let (sar, wrds) = reader.table(name::WRDS, Method::Wrds, Sar::uefi, Sar::acpi);
    let (ewrd, ewrd_status, geo, wgds) = if sar.is_none() {
        // Linux still reads WGDS (and reports it) when WRDS is missing;
        // without an enabled profile1 it is never sent.
        let (geo, wgds) = reader.table(name::WGDS, Method::Wgds, Geo::uefi, Geo::acpi);
        (None, InputStatus::NotRead, geo, wgds)
    } else {
        let (ewrd, ewrd_status) =
            reader.table(name::EWRD, Method::Ewrd, Sar::ewrd_uefi, Sar::ewrd_acpi);
        let (geo, wgds) = if profile.mld || profile.geo_support {
            reader.table(name::WGDS, Method::Wgds, Geo::uefi, Geo::acpi)
        } else {
            (None, InputStatus::NotRead)
        };
        (ewrd, ewrd_status, geo, wgds)
    };
    let mut extra = Extra::default();
    if profile.mld {
        // iwl_mld_get_bios_tables: UATS, UNEB, phy filters, SGOM, puncturing.
        let map = reader.map(name::UATS);
        let unii9 = reader.map(name::UNEB);
        if map.is_some() || unii9.is_some() {
            extra.ap_type = Some(ApType {
                map: map.unwrap_or_else(|| alloc::vec![0; MAP_BYTES]),
                unii9: unii9.unwrap_or_else(|| alloc::vec![0; MAP_BYTES]),
            });
        }
        extra.phy_filters = reader.phy_filters(true);
        extra.sgom = reader.sgom(geo.as_ref());
        extra.puncturing = reader.puncturing();
    } else {
        // iwl_mvm_get_bios_tables (ACPI-only phy filters), then ops.c's
        // SGOM; UATS is read by iwl_mvm_uats_init on AX210 and later.
        extra.phy_filters = reader.phy_filters(false);
        extra.sgom = reader.sgom(geo.as_ref());
        if profile.ax210 {
            extra.ap_type = reader.map(name::UATS).map(|map| ApType {
                map,
                unii9: alloc::vec![0; MAP_BYTES],
            });
        }
    }
    extra.eckv = reader.eckv();
    // iwl_bios_setup_step: integrated Bz and later only.
    if profile.integrated && profile.bz {
        extra.dsbr = reader.dsbr();
    }
    if profile.ax210 {
        extra.step = reader.step();
    }
    extra.dsm = reader.dsm();
    extra.wbem = reader.wbem();
    extra.tas = reader.tas();
    extra.mcc = reader.mcc();
    extra.splc = reader.splc();
    extra.uefi_lock = reader.lock;
    extra.tas_approved = profile.dmi.tas;
    Inputs {
        sar,
        geo,
        ppag,
        ppag_approved: profile.dmi.ppag,
        ewrd,
        status: [wrds, ewrd_status, wgds, ppag_status],
        extra,
    }
}

/// One diagnostic line per acquisition, as Linux's `IWL_DEBUG_RADIO`
/// reports each table it read.
pub(super) fn log(input: &Inputs) {
    let x = &input.extra;
    bios_log!(
        "iwlwifi: BIOS lock={} wrds/ewrd/wgds/ppag={:?} tas={:?} dsm=({},{},{:?}) \
         wbem={:?} punct={:?} sgom={} aptype={} filters={:?} eckv={:?} dsbr={:?} \
         splc={} mcc={:?} step={:?}",
        x.uefi_lock,
        input.status,
        x.tas
            .as_ref()
            .map(|t| (t.source, t.revision, t.selection, t.block.len())),
        x.dsm.source,
        x.dsm.revision,
        x.dsm.values,
        x.wbem,
        x.puncturing,
        x.sgom.is_some(),
        x.ap_type.is_some(),
        x.phy_filters,
        x.eckv,
        x.dsbr,
        x.splc,
        x.mcc,
        x.step
    );
}

#[cfg(any(test, feature = "kernel-test"))]
#[path = "bios_tests.rs"]
mod tests;
