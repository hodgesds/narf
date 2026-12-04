// SPDX-License-Identifier: GPL-2.0-only OR BSD-3-Clause
// SPDX-FileCopyrightText: NARF contributors

// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.
//! Firmware commands built from BIOS tables, following Linux `mvm/fw.c`
//! (`iwl_mvm_lari_cfg`, `iwl_mvm_ppag_init`, `iwl_mvm_sar_init`,
//! `iwl_mvm_sar_geo_init`, `iwl_mvm_sgom_init`, `iwl_mvm_tas_init`,
//! `iwl_mvm_uats_init`) and `mld/regulatory.c` (`iwl_mld_configure_lari`,
//! `iwl_mld_init_ppag`, `iwl_mld_init_sar`, `iwl_mld_init_sgom`,
//! `iwl_mld_init_tas`, `iwl_mld_init_ap_type_tables`). Every command is
//! gated on the firmware's capability TLVs and command versions as Linux
//! gates it; an unknown version is not sent.
use super::bios::Extra;
use super::mld_power::{Inputs, Ppag};
use alloc::vec::Vec;

/// `IWL_UCODE_TLV_CAPA_*` bits.
pub(super) mod capa {
    pub const SET_PPAG: usize = 52;
    pub const TAS_CFG: usize = 53;
    pub const TX_POWER_ACK: usize = 84;
    pub const BIOS_OVERRIDE_UNII4_US_CA: usize = 96;
    pub const PPAG_CHINA_BIOS_SUPPORT: usize = 112;
    pub const CHINA_22_REG_SUPPORT: usize = 117;
    pub const BIOS_OVERRIDE_5G9_FOR_CA: usize = 123;
    pub const UHB_CANADA_TAS_SUPPORT: usize = 124;
    pub const FW_ACCEPTS_RAW_DSM_TABLE: usize = 4 * 32 + 1;
}
/// `IWL_UCODE_TLV_API_*` bits.
pub(super) mod api {
    pub const REDUCE_TX_POWER: usize = 45;
    pub const SAR_TABLE_VER: usize = 55;
}
/// `enum iwl_dsm_funcs`.
pub(super) mod dsm {
    pub const QUERY: usize = 0;
    pub const DISABLE_SRD: usize = 1;
    pub const ENABLE_INDONESIA_5G2: usize = 2;
    pub const ENABLE_6E: usize = 3;
    pub const REGULATORY_CONFIG: usize = 4;
    pub const ENABLE_11AX: usize = 6;
    pub const ENABLE_UNII4_CHAN: usize = 7;
    pub const ACTIVATE_CHANNEL: usize = 8;
    pub const FORCE_DISABLE_CHANNELS: usize = 9;
    pub const ENERGY_DETECTION_THRESHOLD: usize = 10;
    pub const ENABLE_11BE: usize = 12;
    pub const ENABLE_11BN: usize = 13;
    pub const ENABLE_UNII_9: usize = 14;
}

/// Command IDs as (group, command).
pub(super) mod id {
    pub const REDUCE_TX_POWER: (u8, u8) = (1, 0x9f);
    pub const PER_CHAIN_LIMIT_OFFSET: (u8, u8) = (4, 5);
    pub const PER_PLATFORM_ANT_GAIN: (u8, u8) = (4, 7);
    pub const LARI_CONFIG_CHANGE: (u8, u8) = (0xc, 1);
    pub const TAS_CONFIG: (u8, u8) = (0xc, 3);
    pub const SAR_OFFSET_MAPPING_TABLE: (u8, u8) = (0xc, 4);
    pub const MCC_ALLOWED_AP_TYPE: (u8, u8) = (0xc, 5);
    pub const LARI_CONFIG_EXTENSION: (u8, u8) = (0xc, 8);
}

/// `IWL_MCC_US` and `IWL_MCC_CANADA`.
const MCC_US: u16 = 0x5553;
const MCC_CANADA: u16 = 0x4341;

pub(super) use super::firmware_api::PlatformFacts as Facts;

/// What the command builders need from the device and firmware.
pub(super) struct Context<'a> {
    pub facts: Facts,
    /// `iwl_fw_lookup_cmd_ver` (`None` = not advertised).
    pub version: &'a dyn Fn((u8, u8)) -> Option<u8>,
    /// TLV73 `iwl_fw_lookup_cmd_bios_supported_revision`.
    pub bios_revision: &'a dyn Fn(u8, (u8, u8), u8) -> u8,
    /// `CSR_HW_RFID_TYPE(hw_rf_id)`.
    pub rf_type: u32,
    /// AX210 family or later (`mvm` UATS gate; `uhb_supported` holds for
    /// every AX210-family configuration).
    pub ax210: bool,
}

/// One firmware command to publish.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Command {
    pub id: (u8, u8),
    pub body: Vec<u8>,
}

fn put32(body: &mut [u8], at: usize, value: u32) {
    body[at..at + 4].copy_from_slice(&value.to_le_bytes());
}

/// `iwl_m{vm,ld}_get_lari_config_bitmap`'s SRD part.
fn srd_bitmap(extra: &Extra) -> u32 {
    match extra.dsm.get(dsm::DISABLE_SRD) {
        Some(1) => 1 << 1, // DSM_VALUE_SRD_PASSIVE -> ETSI_TO_PASSIVE
        Some(2) => 1 << 2, // DSM_VALUE_SRD_DISABLE -> ETSI_TO_DISABLED
        _ => 0,
    }
}

/// `struct iwl_lari_config_change_cmd` fields by u32 slot.
#[derive(Default)]
struct Lari {
    config: u32,
    uhb: u32,
    ax: u32,
    unii4: u32,
    active: u32,
    force_disable: u32,
    edt: u32,
    mhz320: u32,
    be: u32,
    bn: u32,
    unii9: u32,
    uhb_extension: u32,
    wcpe: u32,
    supported: u32,
}

/// `iwl_mld_configure_lari` (versions12..=15).
pub(super) fn lari_mld(extra: &Extra, cx: &Context<'_>) -> Option<Command> {
    let version = (cx.version)(id::LARI_CONFIG_CHANGE).unwrap_or(12);
    let length = match version {
        15 => 108,
        14 => 104,
        13 => 48,
        12 => 36,
        _ => return None,
    };
    let raw = version >= 13 || cx.facts.capa(capa::FW_ACCEPTS_RAW_DSM_TABLE);
    let mask = |value: u32, allowed: u32| if raw { value } else { value & allowed };
    let d = |function| extra.dsm.get(function);
    let lari = Lari {
        config: srd_bitmap(extra),
        ax: d(dsm::ENABLE_11AX).map_or(0, |v| mask(v, 0xf)),
        unii4: d(dsm::ENABLE_UNII4_CHAN).map_or(0, |v| mask(v, 0x3f)),
        active: d(dsm::ACTIVATE_CHANNEL).map_or(0, |v| mask(v, 0x7f)),
        uhb: d(dsm::ENABLE_6E).unwrap_or(0),
        force_disable: d(dsm::FORCE_DISABLE_CHANNELS).map_or(0, |v| mask(v, 0x7ff)),
        edt: d(dsm::ENERGY_DETECTION_THRESHOLD).map_or(0, |v| mask(v, 0x7f_fff0)),
        mhz320: extra.wbem.map_or(0, |w| w.value),
        be: d(dsm::ENABLE_11BE).unwrap_or(0),
        bn: d(dsm::ENABLE_11BN).unwrap_or(0),
        unii9: d(dsm::ENABLE_UNII_9).unwrap_or(0),
        uhb_extension: d(dsm::REGULATORY_CONFIG).unwrap_or(0),
        supported: d(dsm::QUERY).unwrap_or(0),
        wcpe: extra.puncturing.map_or(0, |p| p.value),
    };
    // Linux tests every field of the full structure, then truncates it.
    if [
        lari.config,
        lari.uhb,
        lari.uhb_extension,
        lari.ax,
        lari.unii4,
        lari.active,
        lari.force_disable,
        lari.edt,
        lari.mhz320,
        lari.be,
        lari.bn,
        lari.unii9,
        lari.wcpe,
        lari.supported,
    ]
    .iter()
    .all(|v| *v == 0)
    {
        return None;
    }
    let mut body = alloc::vec![0; 108];
    for (slot, value) in [
        lari.config,
        lari.uhb,
        lari.ax,
        lari.unii4,
        lari.active,
        lari.force_disable,
        lari.edt,
        lari.mhz320,
        lari.be,
        lari.bn,
        lari.unii9,
    ]
    .into_iter()
    .enumerate()
    {
        put32(&mut body, slot * 4, value);
    }
    body[44] = extra.dsm.source;
    body[45] = extra.dsm.revision;
    put32(&mut body, 48, lari.uhb_extension);
    if let Some(p) = extra.puncturing {
        body[52] = p.source;
        body[53] = p.revision;
    }
    put32(&mut body, 56, lari.wcpe);
    if let Some(w) = extra.wbem {
        body[60] = w.source;
        body[61] = w.revision;
    }
    put32(&mut body, 104, lari.supported);
    body.truncate(length);
    Some(Command {
        id: id::LARI_CONFIG_CHANGE,
        body,
    })
}

/// `iwl_mvm_send_lari_cfg_extension` then `iwl_mvm_fill_lari_config`.
pub(super) fn lari_mvm(extra: &Extra, cx: &Context<'_>) -> Vec<Command> {
    let mut out = Vec::new();
    let d = |function| extra.dsm.get(function);
    if (cx.version)(id::LARI_CONFIG_EXTENSION).unwrap_or(0) >= 1 {
        if let Some(value) = d(dsm::REGULATORY_CONFIG) {
            let mut body = alloc::vec![0; 48];
            body[0] = extra.dsm.source;
            body[1] = extra.dsm.revision;
            put32(&mut body, 4, value);
            out.push(Command {
                id: id::LARI_CONFIG_EXTENSION,
                body,
            });
        }
    }
    let version = (cx.version)(id::LARI_CONFIG_CHANGE).unwrap_or(1);
    let length = match version {
        12 => 36,
        8 => 28,
        6 => 24,
        _ => 4,
    };
    let raw = cx.facts.capa(capa::FW_ACCEPTS_RAW_DSM_TABLE);
    let mut config = 0;
    // IWL_CFG_RF_TYPE_{JF2,JF1,HR2,HR1}
    if matches!(cx.rf_type, 0x105 | 0x108 | 0x10a | 0x10c)
        && d(dsm::ENABLE_INDONESIA_5G2) == Some(1)
    {
        config |= 1 << 3;
    }
    config |= srd_bitmap(extra);
    if cx.facts.capa(capa::CHINA_22_REG_SUPPORT) {
        // A missing DSM keeps China 2022 enabled (DSM_MASK_CHINA_22_REG).
        if d(dsm::REGULATORY_CONFIG).is_none_or(|v| v & (1 << 2) != 0) {
            config |= 1 << 7;
        }
    }
    let ax = d(dsm::ENABLE_11AX).map_or(0, |v| if raw { v } else { v & 0xf });
    let unii4 = d(dsm::ENABLE_UNII4_CHAN).map_or(0, |mut v| {
        if !raw {
            v &= 0x3f;
            if version < 12 && !cx.facts.capa(capa::BIOS_OVERRIDE_5G9_FOR_CA) {
                v &= !((1 << 4) | (1 << 5));
            }
        }
        v
    });
    let active = d(dsm::ACTIVATE_CHANNEL).map_or(0, |mut v| {
        if !raw {
            v &= 0x7f;
            if version < 8 {
                v &= !(1 << 4); // ACTIVATE_5G2_IN_WW_MASK
            }
            if version < 12 && !cx.facts.capa(capa::BIOS_OVERRIDE_UNII4_US_CA) {
                v &= 0x1f;
            }
        }
        v
    });
    let uhb = d(dsm::ENABLE_6E).unwrap_or(0);
    let force = d(dsm::FORCE_DISABLE_CHANNELS).map_or(0, |v| if raw { v } else { v & 0x7ff });
    let edt = d(dsm::ENERGY_DETECTION_THRESHOLD).map_or(0, |v| if raw { v } else { v & 0x7f_fff0 });
    let mhz320 = extra.wbem.map_or(0, |w| w.value);
    let be = d(dsm::ENABLE_11BE).unwrap_or(0);
    let fields = [config, uhb, ax, unii4, active, force, edt, mhz320, be];
    if fields.iter().any(|v| *v != 0) {
        let mut body = alloc::vec![0; 36];
        for (slot, value) in fields.into_iter().enumerate() {
            put32(&mut body, slot * 4, value);
        }
        body.truncate(length);
        out.push(Command {
            id: id::LARI_CONFIG_CHANGE,
            body,
        });
    }
    out
}

/// `iwl_add_mcc_to_tas_block_list` for US and Canada when the DMI vendor
/// is not TAS-approved; `None` when the list has no room (not sent).
fn tas_block_list(extra: &Extra, tas: &super::bios::Tas) -> Option<Vec<u16>> {
    let mut block = tas.block.clone();
    if !extra.tas_approved {
        for mcc in [MCC_US, MCC_CANADA] {
            if !block.contains(&mcc) {
                if block.len() >= 16 {
                    return None;
                }
                block.push(mcc);
            }
        }
    }
    Some(block)
}

/// `struct iwl_tas_config_cmd` (v5).
fn tas_v5(tas: &super::bios::Tas, block: &[u16]) -> Vec<u8> {
    let mut body = alloc::vec![0; 44];
    body[..2].copy_from_slice(&(block.len() as u16).to_le_bytes());
    for (i, mcc) in block.iter().enumerate() {
        body[2 + 2 * i..4 + 2 * i].copy_from_slice(&mcc.to_le_bytes());
    }
    body[36] = tas.source;
    body[37] = tas.revision;
    put32(&mut body, 40, tas.selection);
    body
}

/// `iwl_mld_init_tas`: v5, sent for enabled and disabled tables alike.
pub(super) fn tas_mld(extra: &Extra, cx: &Context<'_>) -> Option<Command> {
    if !cx.facts.capa(capa::TAS_CFG) {
        return None;
    }
    // Linux always builds v5; a firmware advertising another version is
    // not given a guessed layout.
    if !matches!((cx.version)(id::TAS_CONFIG), None | Some(5)) {
        return None;
    }
    let tas = extra.tas.as_ref()?;
    let block = tas_block_list(extra, tas)?;
    Some(Command {
        id: id::TAS_CONFIG,
        body: tas_v5(tas, &block),
    })
}

/// `iwl_mvm_tas_init` (versions2..=5).
pub(super) fn tas_mvm(extra: &Extra, cx: &Context<'_>) -> Option<Command> {
    if !cx.facts.capa(capa::TAS_CFG) {
        return None;
    }
    let version = (cx.version)(id::TAS_CONFIG)?;
    let tas = extra.tas.as_ref()?;
    if !tas.enabled && version < 5 {
        return None;
    }
    let block = tas_block_list(extra, tas)?;
    if version == 5 {
        return Some(Command {
            id: id::TAS_CONFIG,
            body: tas_v5(tas, &block),
        });
    }
    if !(2..=4).contains(&version) {
        return None;
    }
    // iwl_parse_tas_selection
    let bit = |n: u32| u8::from(tas.selection & (1 << n) != 0);
    let (override_iec, enable_iec, usa_uhb) = if tas.revision > 0 {
        (bit(1), bit(2), bit(16))
    } else {
        (0, 0, 0)
    };
    let canada_uhb = if tas.revision > 1 { bit(15) } else { 0 };
    let mut body = alloc::vec![0; if version == 2 { 68 } else { 72 }];
    put32(&mut body, 0, block.len() as u32);
    for (i, mcc) in block.iter().enumerate() {
        put32(&mut body, 4 + 4 * i, u32::from(*mcc));
    }
    match version {
        4 => {
            body[68] = override_iec;
            body[69] = enable_iec;
            body[70] = usa_uhb;
            if cx.facts.capa(capa::UHB_CANADA_TAS_SUPPORT) && canada_uhb != 0 {
                body[71] = 1; // TAS_UHB_ALLOWED_CANADA
            }
        }
        3 => {
            body[68] = override_iec;
            body[70] = enable_iec;
        }
        _ => {}
    }
    Some(Command {
        id: id::TAS_CONFIG,
        body,
    })
}

/// `struct iwl_sar_offset_mapping_cmd`: the sanitized map and two
/// reserved bytes. MVM requires version2; MLD sends it unversioned.
pub(super) fn sgom(extra: &Extra, cx: &Context<'_>, mld: bool) -> Option<Command> {
    let map = extra.sgom.as_ref()?;
    let version = (cx.version)(id::SAR_OFFSET_MAPPING_TABLE);
    if !mld && version != Some(2) || mld && !matches!(version, None | Some(2)) {
        return None;
    }
    let mut body = map.clone();
    body.extend_from_slice(&[0, 0]);
    Some(Command {
        id: id::SAR_OFFSET_MAPPING_TABLE,
        body,
    })
}

/// `iwl_mvm_uats_init` (AX210+, version1) / `iwl_mld_init_ap_type_tables`
/// (version1 sends the UATS map only, version2 adds the UNII-9 map).
pub(super) fn ap_type(extra: &Extra, cx: &Context<'_>, mld: bool) -> Option<Command> {
    let tables = extra.ap_type.as_ref()?;
    let version = if mld {
        (cx.version)(id::MCC_ALLOWED_AP_TYPE).unwrap_or(1)
    } else {
        if !cx.ax210 {
            return None;
        }
        (cx.version)(id::MCC_ALLOWED_AP_TYPE)?
    };
    let mut body = tables.map.clone();
    match version {
        1 => body.extend_from_slice(&[0, 0]),
        2 if mld => body.extend_from_slice(&tables.unii9),
        _ => return None,
    }
    Some(Command {
        id: id::MCC_ALLOWED_AP_TYPE,
        body,
    })
}

/// `iwl_mvm_sar_select_profile(1, 1)` layout choice.
fn sar_layout_mvm(cx: &Context<'_>) -> u8 {
    match (cx.version)(id::REDUCE_TX_POWER).unwrap_or(3) {
        version @ 8..=10 => version,
        _ if cx.facts.api(api::REDUCE_TX_POWER) => 5,
        _ if cx.facts.capa(capa::TX_POWER_ACK) => 4,
        _ => 3,
    }
}

/// `iwl_mvm_sar_geo_init` layout choice.
fn geo_layout_mvm(cx: &Context<'_>) -> u8 {
    match (cx.version)(id::PER_CHAIN_LIMIT_OFFSET) {
        Some(version @ 3..=5) => version,
        _ if cx.facts.api(api::SAR_TABLE_VER) => 2,
        _ => 1,
    }
}

/// The power commands after device-power configuration, in Linux order:
/// PPAG, SAR, geographic SAR, SGOM, TAS, then the AP-type table.
/// Errors are the cases where Linux fails firmware configuration.
pub(super) fn power(
    input: &Inputs,
    cx: &Context<'_>,
    mld: bool,
) -> Result<Vec<Command>, &'static str> {
    let mut out = Vec::new();
    let ppag = input.ppag.clone().unwrap_or_else(Ppag::disabled);
    if input.ppag_approved {
        if mld {
            let version =
                (cx.version)(id::PER_PLATFORM_ANT_GAIN).ok_or("missing MLD PPAG command ABI")?;
            let maximum = if version == 5 {
                u8::MAX
            } else {
                (cx.bios_revision)(
                    ppag.source(),
                    id::PER_PLATFORM_ANT_GAIN,
                    if version == 7 { 4 } else { 5 },
                )
            };
            if let Some(body) = ppag.command(version, maximum)? {
                out.push(Command {
                    id: id::PER_PLATFORM_ANT_GAIN,
                    body,
                });
            }
        } else if cx.facts.capa(capa::SET_PPAG) {
            let version = (cx.version)(id::PER_PLATFORM_ANT_GAIN).unwrap_or(1);
            if let Some(body) =
                ppag.command_mvm(version, cx.facts.capa(capa::PPAG_CHINA_BIOS_SUPPORT))
            {
                out.push(Command {
                    id: id::PER_PLATFORM_ANT_GAIN,
                    body,
                });
            }
        }
    }
    if let Some(sar) = &input.sar {
        let layout = if mld {
            (cx.version)(id::REDUCE_TX_POWER).unwrap_or(10)
        } else {
            sar_layout_mvm(cx)
        };
        if mld && !matches!(layout, 10 | 11) {
            return Err("unsupported MLD REDUCE_TX_POWER version");
        }
        if let Some(body) = sar.command(layout)? {
            // iwl_mvm_sar_select_profile: the enabled profile also goes
            // to CSME (mvm only).
            #[cfg(feature = "builtin")]
            if !mld {
                super::mei::set_power_limit(&sar.mei_power_limit(layout)?);
            }
            out.push(Command {
                id: id::REDUCE_TX_POWER,
                body,
            });
            if let Some(geo) = &input.geo {
                if mld {
                    let version = (cx.version)(id::PER_CHAIN_LIMIT_OFFSET)
                        .ok_or("missing MLD geographic SAR command ABI")?;
                    out.push(Command {
                        id: id::PER_CHAIN_LIMIT_OFFSET,
                        body: geo.command(version)?,
                    });
                } else if super::bios::geo_support(cx.facts.ucode_version) {
                    out.push(Command {
                        id: id::PER_CHAIN_LIMIT_OFFSET,
                        body: geo.command(geo_layout_mvm(cx))?,
                    });
                }
            }
        }
    }
    out.extend(sgom(&input.extra, cx, mld));
    out.extend(if mld {
        tas_mld(&input.extra, cx)
    } else {
        tas_mvm(&input.extra, cx)
    });
    out.extend(ap_type(&input.extra, cx, mld));
    Ok(out)
}

/// The LARI commands Linux sends right after SoC configuration.
pub(super) fn lari(input: &Inputs, cx: &Context<'_>, mld: bool) -> Vec<Command> {
    if mld {
        lari_mld(&input.extra, cx).into_iter().collect()
    } else {
        lari_mvm(&input.extra, cx)
    }
}
