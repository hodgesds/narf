// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.

//! Linux fw/{regulatory,acpi,uefi}.c acquisition order and the mvm/fw.c and
//! mld/regulatory.c command layouts, against a scripted BIOS.
use super::super::bios_cmd::{self, capa, Context, Facts};
use super::*;
use alloc::vec;
use narf_kernel_test::{kernel_test_in, TestResult};

#[derive(Default)]
struct Fake {
    acpi: Vec<(Method, Value)>,
    dsm: Vec<(u8, Value)>,
    uefi: Vec<(&'static str, Guid, Vec<u8>)>,
}
impl Platform for Fake {
    fn acpi(&mut self, method: Method) -> Result<Option<Value>, InputStatus> {
        Ok(self
            .acpi
            .iter()
            .find(|(m, _)| *m == method)
            .map(|(_, v)| v.clone()))
    }
    fn dsm(&mut self, function: u8) -> Result<Option<Value>, InputStatus> {
        Ok(self
            .dsm
            .iter()
            .find(|(f, _)| *f == function)
            .map(|(_, v)| v.clone()))
    }
    fn uefi(&mut self, name: &'static str, guid: Guid) -> Option<Vec<u8>> {
        self.uefi
            .iter()
            .find(|(n, g, _)| *n == name && *g == guid)
            .map(|(_, _, b)| b.clone())
    }
}
fn table(revision: u64, fields: &[u64]) -> Value {
    Value::Package(narf_aml::shared_vec_of([
        Value::Integer(revision),
        Value::Package(narf_aml::shared_vec_of(
            fields.iter().map(|v| Value::Integer(*v)),
        )),
    ]))
}
fn mld() -> Profile {
    Profile {
        mld: true,
        ax210: true,
        bz: true,
        integrated: true,
        geo_support: true,
        dmi: Dmi::default(),
    }
}
fn mvm() -> Profile {
    Profile {
        mld: false,
        ax210: false,
        bz: false,
        integrated: false,
        geo_support: true,
        dmi: Dmi::default(),
    }
}
fn wrds_acpi(first: u64) -> Value {
    let mut fields = vec![7, 3];
    fields.extend((0..10).map(|i| first + i));
    table(0, &fields)
}
fn wrds_uefi(first: u8) -> Vec<u8> {
    let mut bytes = vec![2, 1, 0, 0, 0];
    bytes.extend((0..44).map(|i| first + i as u8));
    bytes
}
fn glai(status: u64) -> (Method, Value) {
    (Method::Glai, table(0, &[7, status]))
}
fn first_limit(input: &Inputs) -> Option<u8> {
    let body = input.sar.as_ref()?.command(10).ok()??;
    Some(body[10])
}

fn uefi_first_only_when_glai_locked() -> Result<(), &'static str> {
    let mut fake = Fake {
        acpi: vec![(Method::Wrds, wrds_acpi(40))],
        uefi: vec![(name::WRDS, Guid::Wifi, wrds_uefi(60))],
        ..Fake::default()
    };
    if first_limit(&acquire(&mut fake, mld())) != Some(40) {
        return Err("unlocked UEFI table replaced ACPI WRDS");
    }
    fake.acpi.push(glai(3));
    if first_limit(&acquire(&mut fake, mld())) != Some(40) {
        return Err("GLAI status above ACPI_GLAI_MAX_STATUS was adopted");
    }
    fake.acpi.pop();
    fake.acpi.push(glai(1));
    let input = acquire(&mut fake, mld());
    if first_limit(&input) != Some(60) || input.extra.uefi_lock != 1 {
        return Err("locked UEFI WRDS was not read first");
    }
    // UEFI WRDS carries no reduced-power flags; ACPI's flags>>1 does.
    if input.sar.as_ref().unwrap().command(10).unwrap().unwrap()[104] != 0 {
        return Err("UEFI WRDS adopted ACPI reduced-power flags");
    }
    fake.uefi[0].2[0] = 9;
    let input = acquire(&mut fake, mld());
    if first_limit(&input) != Some(40)
        || input.sar.as_ref().unwrap().command(10).unwrap().unwrap()[104] != 1
    {
        return Err("invalid UEFI WRDS did not fall back to ACPI");
    }
    Ok(())
}

fn dsm_cache_and_lari() -> Result<(), &'static str> {
    let query: u32 = (1 << 1) | (1 << 5) | (1 << 6) | (1 << 12);
    let mut fake = Fake {
        dsm: vec![
            (
                0,
                Value::Buffer(narf_aml::shared_bytes(&query.to_le_bytes())),
            ),
            (1, Value::Buffer(narf_aml::shared_vec_of([2, 0xee]))),
            (5, Value::Integer(99)),
            (6, Value::Integer(0x1f)),
            (12, Value::Integer(3)),
        ],
        ..Fake::default()
    };
    let input = acquire(&mut fake, mld());
    let dsm = input.extra.dsm;
    if dsm.source != SOURCE_ACPI
        || dsm.get(0) != Some(query)
        || dsm.get(1) != Some(2)
        || dsm.get(5).is_some()
        || dsm.get(6) != Some(0x1f)
        || dsm.get(12) != Some(3)
    {
        return Err("ACPI DSM cache differs from iwl_acpi_load_dsm_values");
    }
    let lari = |version: Option<u8>, raw: bool| {
        let facts = if raw {
            Facts::with(&[capa::FW_ACCEPTS_RAW_DSM_TABLE], &[], 0)
        } else {
            Facts::default()
        };
        let version_of = move |_: (u8, u8)| version;
        let revision = |_: u8, _: (u8, u8), d: u8| d;
        let cx = Context {
            facts,
            version: &version_of,
            bios_revision: &revision,
            rf_type: 0,
            ax210: true,
        };
        bios_cmd::lari_mld(&input.extra, &cx).map(|c| c.body)
    };
    let v12 = lari(None, false).ok_or("LARI with DSM data not sent")?;
    if v12.len() != 36 || v12[..4] != 4u32.to_le_bytes() || v12[8] != 0xf || v12[32] != 3 {
        return Err("LARI v12 SRD/11ax mask/11be layout");
    }
    if lari(None, true).unwrap()[8] != 0x1f {
        return Err("raw-DSM capability still masked 11ax");
    }
    let v13 = lari(Some(13), false).unwrap();
    if v13.len() != 48 || v13[8] != 0x1f || v13[44..46] != [SOURCE_ACPI, 0] {
        return Err("LARI v13 raw table or BIOS header");
    }
    let v15 = lari(Some(15), false).unwrap();
    if v15.len() != 108 || v15[104..108] != query.to_le_bytes() || lari(Some(11), false).is_some() {
        return Err("LARI v15 supported-DSM bitmap or unknown-version refusal");
    }
    let empty = acquire(&mut Fake::default(), mld());
    let version_of = |_: (u8, u8)| Some(12);
    let revision = |_: u8, _: (u8, u8), d: u8| d;
    let cx = Context {
        facts: Facts::default(),
        version: &version_of,
        bios_revision: &revision,
        rf_type: 0,
        ax210: true,
    };
    if bios_cmd::lari_mld(&empty.extra, &cx).is_some() {
        return Err("all-zero LARI was sent");
    }
    // UEFI general configuration replaces the ACPI cache when locked.
    let mut uefi = vec![0; 129];
    uefi[0] = 4;
    uefi[1..5].copy_from_slice(&((1u32 << 3) | (1 << 5)).to_le_bytes());
    uefi[1 + 12..1 + 16].copy_from_slice(&7u32.to_le_bytes());
    uefi[1 + 20..1 + 24].copy_from_slice(&9u32.to_le_bytes());
    fake.acpi.push(glai(2));
    fake.uefi.push((name::DSM, Guid::Wifi, uefi));
    let dsm = acquire(&mut fake, mld()).extra.dsm;
    if dsm.source != SOURCE_UEFI
        || dsm.revision != 4
        || dsm.get(3) != Some(7)
        || dsm.get(5).is_some()
        || dsm.get(0) != Some((1 << 3) | (1 << 5))
        || dsm.get(1).is_some()
    {
        return Err("UEFI DSM revision/valid bitmap/function5 refusal");
    }
    Ok(())
}

fn lari_mvm_masks_and_extension() -> Result<(), &'static str> {
    let mut fake = Fake {
        dsm: vec![
            (0, Value::Integer((1 << 2) | (1 << 4) | (1 << 7) | (1 << 8))),
            (2, Value::Integer(1)),
            (4, Value::Integer(0)),
            (7, Value::Integer(0x3f)),
            (8, Value::Integer(0x7f)),
        ],
        ..Fake::default()
    };
    let input = acquire(&mut fake, mvm());
    let run = |version: Option<u8>, extension: Option<u8>, facts: Facts, rf: u32| {
        let version_of = move |id: (u8, u8)| match id {
            bios_cmd::id::LARI_CONFIG_EXTENSION => extension,
            _ => version,
        };
        let revision = |_: u8, _: (u8, u8), d: u8| d;
        let cx = Context {
            facts,
            version: &version_of,
            bios_revision: &revision,
            rf_type: rf,
            ax210: false,
        };
        bios_cmd::lari_mvm(&input.extra, &cx)
    };
    let out = run(Some(6), Some(1), Facts::default(), 0x10a);
    if out.len() != 2
        || out[0].id != bios_cmd::id::LARI_CONFIG_EXTENSION
        || out[0].body.len() != 48
        || out[0].body[..8] != [SOURCE_ACPI, 0, 0, 0, 0, 0, 0, 0]
    {
        return Err("LARI_CONFIG_EXTENSION header/value");
    }
    let body = &out[1].body;
    // HR2 Indonesia, CA unii4 bits cleared below v12, 5G2-WW cleared
    // below v8 and US/CA activation cleared without capability96.
    if body.len() != 24
        || body[..4] != (1u32 << 3).to_le_bytes()
        || body[12..16] != 0x0fu32.to_le_bytes()
        || body[16..20] != 0x0fu32.to_le_bytes()
    {
        return Err("MVM LARI v6 Indonesia/UNII-4/activate masks");
    }
    let body = &run(
        Some(12),
        None,
        Facts::with(&[capa::CHINA_22_REG_SUPPORT], &[], 0),
        0x10d,
    )[0]
    .body;
    if body.len() != 36
        || body[..4] != 0u32.to_le_bytes()
        || body[12..16] != 0x3fu32.to_le_bytes()
        || body[16..20] != 0x7fu32.to_le_bytes()
    {
        return Err("MVM LARI v12 GF masks or China-2022 with explicit zero");
    }
    if run(None, None, Facts::default(), 0x10a)[0].body.len() != 4 {
        return Err("MVM LARI default version is not the v1 bitmap");
    }
    Ok(())
}

fn tas_layouts_and_block_list() -> Result<(), &'static str> {
    let mut fields = vec![7, 0x1_0007, 1, 0x4652];
    fields.extend([0; 15]);
    let mut fake = Fake {
        acpi: vec![(Method::Wtas, table(1, &fields))],
        ..Fake::default()
    };
    let input = acquire(&mut fake, mvm());
    let tas = input.extra.tas.clone().ok_or("ACPI WTAS rev1 rejected")?;
    if !tas.enabled || tas.block != [0x4652] || tas.source != SOURCE_ACPI {
        return Err("ACPI WTAS selection/block list");
    }
    let run = |extra: &Extra, version: Option<u8>, facts: Facts, mld: bool| {
        let version_of = move |_: (u8, u8)| version;
        let revision = |_: u8, _: (u8, u8), d: u8| d;
        let cx = Context {
            facts,
            version: &version_of,
            bios_revision: &revision,
            rf_type: 0,
            ax210: true,
        };
        if mld {
            bios_cmd::tas_mld(extra, &cx)
        } else {
            bios_cmd::tas_mvm(extra, &cx)
        }
        .map(|c| c.body)
    };
    let facts = Facts::with(&[capa::TAS_CFG, capa::UHB_CANADA_TAS_SUPPORT], &[], 0);
    let v4 = run(&input.extra, Some(4), facts, false).ok_or("MVM TAS v4 not sent")?;
    if v4.len() != 72
        || v4[..4] != 3u32.to_le_bytes()
        || v4[8..12] != 0x5553u32.to_le_bytes()
        || v4[12..16] != 0x4341u32.to_le_bytes()
        || v4[68..72] != [1, 1, 1, 0]
    {
        return Err("MVM TAS v4 DMI block list or selection bits");
    }
    let v3 = run(&input.extra, Some(3), facts, false).unwrap();
    if v3.len() != 72 || v3[68..72] != [1, 0, 1, 0] {
        return Err("MVM TAS v3 u16 IEC fields");
    }
    if run(&input.extra, Some(2), facts, false).unwrap().len() != 68
        || run(&input.extra, Some(6), facts, false).is_some()
        || run(&input.extra, Some(4), Facts::default(), false).is_some()
    {
        return Err("MVM TAS v2 extent, unknown version or capability gate");
    }
    let mut disabled = input.extra.clone();
    disabled.tas.as_mut().unwrap().enabled = false;
    disabled.tas_approved = true;
    if run(&disabled, Some(4), facts, false).is_some() {
        return Err("disabled TAS sent below v5");
    }
    let v5 = run(&disabled, Some(5), facts, false).ok_or("disabled TAS v5 skipped")?;
    if v5.len() != 44
        || v5[..4] != [1, 0, 0x52, 0x46]
        || v5[36..38] != [SOURCE_ACPI, 1]
        || v5[40..44] != 0x1_0007u32.to_le_bytes()
    {
        return Err("TAS v5 approved block list/header/selection");
    }
    if run(&disabled, None, facts, true) != Some(v5.clone())
        || run(&disabled, Some(4), facts, true).is_some()
    {
        return Err("MLD TAS is not the v5 layout");
    }
    let mut uefi = vec![0; 38];
    uefi[0] = 2;
    uefi[5] = 17;
    if uefi_tas(&uefi).is_some() {
        return Err("UEFI WTAS block list beyond 16 accepted");
    }
    uefi[5] = 1;
    uefi[6..8].copy_from_slice(&0x4652u16.to_le_bytes());
    if uefi_tas(&uefi).map(|t| (t.source, t.block)) != Some((SOURCE_UEFI, vec![0x4652])) {
        return Err("UEFI WTAS layout");
    }
    Ok(())
}

fn scalar_tables_follow_linux() -> Result<(), &'static str> {
    let mut fake = Fake {
        acpi: vec![
            (Method::Wbem, table(0, &[7, 0xff])),
            (Method::Wrdd, table(0, &[7, 0x434e])),
            (Method::Splc, table(0, &[7, 1000])),
            (Method::Eckv, table(0, &[7, 1])),
            (Method::Dsbr, table(1, &[7, 0x300])),
        ],
        uefi: vec![
            (name::STEP, Guid::WifiBt, vec![1, 0, 2, 3, 4, 5]),
            (name::UATS, Guid::Wifi, {
                let mut map = vec![1];
                map.extend([0x11; MAP_BYTES]);
                map
            }),
        ],
        ..Fake::default()
    };
    let input = acquire(&mut fake, mld());
    let x = &input.extra;
    if x.wbem
        != Some(BiosValue {
            source: SOURCE_ACPI,
            revision: 0,
            value: 3,
        })
        || x.mcc != Some(*b"CN")
        || x.splc != 0
        || x.eckv != Some(1)
        || x.dsbr != Some(0x300)
        || x.step != Some([1 | 2 << 8 | 3 << 16 | 4 << 24, 5])
        || x.ap_type.as_ref().map(|a| (a.map[0], a.unii9[0])) != Some((0x11, 0))
    {
        return Err("WBEM mask, WRDD, SPLC check, ECKV, DSBR, STEP or UATS");
    }
    if acquire(&mut fake, mvm()).extra.dsbr.is_some()
        || acquire(&mut fake, mvm()).extra.ap_type.is_some()
    {
        return Err("DSBR/UATS read outside Linux's integrated-Bz/AX210 scope");
    }
    fake.acpi[1] = (Method::Wrdd, table(0, &[7, 0x5553]));
    fake.acpi.push(glai(1));
    fake.uefi
        .push((name::SPLC, Guid::Wifi, vec![0, 0xe8, 3, 0, 0]));
    fake.uefi
        .push((name::ECKV, Guid::Wifi, vec![0, 0, 0, 0, 0]));
    let x = acquire(&mut fake, mld()).extra;
    if x.mcc.is_some() || x.splc != 1000 || x.eckv != Some(1) {
        return Err("non-China WRDD, UEFI SPLC or ECKV GUID");
    }
    // The AX210 boot-time read of ECKV alone (POWER_TABLE 32K clock).
    if !eckv_valid(&mut fake) {
        return Err("ECKV read alone differs from the table read");
    }
    Ok(())
}

fn sgom_needs_geo_and_sanitizes() -> Result<(), &'static str> {
    let mut wgds = vec![7, 3];
    wgds.extend((0..8 * 12).map(|i| i as u64 % 50));
    let mut sgom = vec![1];
    sgom.extend([0x37; MAP_BYTES]);
    let mut fake = Fake {
        uefi: vec![(name::SGOM, Guid::Wifi, sgom)],
        ..Fake::default()
    };
    if acquire(&mut fake, mld()).extra.sgom.is_some() {
        return Err("SGOM read without a geographic SAR table");
    }
    fake.acpi.push((Method::Wgds, table(4, &wgds)));
    let input = acquire(&mut fake, mld());
    let map = input.extra.sgom.as_ref().ok_or("SGOM not read with WGDS")?;
    if map[0] != 0x30 || map.len() != MAP_BYTES {
        return Err("SGOM nibble beyond geo_num_profiles kept");
    }
    let version_of = |_: (u8, u8)| Some(2);
    let revision = |_: u8, _: (u8, u8), d: u8| d;
    let cx = Context {
        facts: Facts::default(),
        version: &version_of,
        bios_revision: &revision,
        rf_type: 0,
        ax210: true,
    };
    let body = bios_cmd::sgom(&input.extra, &cx, false).ok_or("SGOM v2 not sent")?;
    if body.body.len() != 340 {
        return Err("SAR_OFFSET_MAPPING_TABLE extent");
    }
    Ok(())
}

fn mvm_power_layouts() -> Result<(), &'static str> {
    let mut wgds = vec![7];
    wgds.extend((0..3 * 6).map(|i| 10 + i as u64));
    let mut fake = Fake {
        acpi: vec![
            (Method::Wrds, wrds_acpi(40)),
            (Method::Wgds, table(0, &wgds)),
        ],
        ..Fake::default()
    };
    let mut input = acquire(&mut fake, mvm());
    let run = |input: &Inputs, sar: Option<u8>, geo: Option<u8>, facts: Facts| {
        let version_of = move |id: (u8, u8)| match id {
            bios_cmd::id::REDUCE_TX_POWER => sar,
            bios_cmd::id::PER_CHAIN_LIMIT_OFFSET => geo,
            bios_cmd::id::PER_PLATFORM_ANT_GAIN => Some(1),
            _ => None,
        };
        let revision = |_: u8, _: (u8, u8), d: u8| d;
        let cx = Context {
            facts,
            version: &version_of,
            bios_revision: &revision,
            rf_type: 0,
            ax210: false,
        };
        bios_cmd::power(input, &cx, false).unwrap()
    };
    let serial = 0x4d;
    let lengths =
        |out: Vec<bios_cmd::Command>| out.iter().map(|c| c.body.len()).collect::<Vec<_>>();
    if lengths(run(&input, None, None, Facts::with(&[], &[45, 55], serial))) != [44, 32]
        || lengths(run(&input, None, None, Facts::with(&[84], &[], serial))) != [40, 28]
        || lengths(run(&input, None, Some(3), Facts::with(&[], &[], serial))) != [36, 44]
        || lengths(run(&input, Some(9), Some(4), Facts::with(&[], &[], serial))) != [40, 72]
        || lengths(run(&input, Some(10), Some(5), Facts::with(&[], &[], 0x11))) != [108, 104]
        || lengths(run(&input, Some(10), Some(5), Facts::with(&[], &[], 0x10))) != [108]
    {
        return Err("MVM SAR/geo layout selection or iwl_sar_geo_support");
    }
    let v9 = &run(&input, Some(9), None, Facts::default())[0].body;
    if v9[10..12] != [0, 0] || v9[12] != 40 || v9[12 + 2 * 5] != 45 {
        return Err("REDUCE_TX_POWER v9 per-chain offset");
    }
    let v1 = &run(&input, None, None, Facts::with(&[], &[], serial))[1].body;
    if v1[4..8] != [10, 0, 11, 12] || v1[8..12] != [13, 0, 14, 15] {
        return Err("geo v1 profile/band layout");
    }
    // PPAG v1: modes required, China needs capability112, gains bounded.
    input.ppag_approved = true;
    let mut ppag = vec![7, 3];
    ppag.extend([8; 10]);
    fake.acpi.push((Method::Ppag, table(0, &ppag)));
    let mut approved = acquire(&mut fake, mvm());
    approved.ppag_approved = true;
    let ppag_facts = Facts::with(&[capa::SET_PPAG], &[45], serial);
    let out = run(&approved, None, None, ppag_facts);
    if out[0].id != bios_cmd::id::PER_PLATFORM_ANT_GAIN
        || out[0].body.len() != 16
        || out[0].body[..4] != [1, 0, 0, 0]
    {
        return Err("PPAG v1 China mask without capability112");
    }
    let china = Facts::with(
        &[capa::SET_PPAG, capa::PPAG_CHINA_BIOS_SUPPORT],
        &[45],
        serial,
    );
    if run(&approved, None, None, china)[0].body[..4] != [3, 0, 0, 0] {
        return Err("PPAG v1 China mode with capability112");
    }
    let mut ppag = vec![7, 3, 25];
    ppag.extend([8; 9]);
    fake.acpi.pop();
    fake.acpi.push((Method::Ppag, table(0, &ppag)));
    let mut high = acquire(&mut fake, mvm());
    high.ppag_approved = true;
    if run(&high, None, None, ppag_facts)[0].id == bios_cmd::id::PER_PLATFORM_ANT_GAIN
        || run(&input, None, None, Facts::default())[0].id == bios_cmd::id::PER_PLATFORM_ANT_GAIN
    {
        return Err("out-of-range PPAG v1 gain or missing capability52 sent");
    }
    Ok(())
}

fn uefi_ewrd_ppag_extents() -> Result<(), &'static str> {
    let mut ewrd = vec![2, 1, 0, 0, 0, 2, 0, 0, 0];
    ewrd.extend([5; 3 * 44]);
    if Sar::ewrd_uefi(&ewrd).map(|p| p.len()) != Ok(2) {
        return Err("UEFI EWRD rev2 with two profiles");
    }
    ewrd[5] = 4;
    if Sar::ewrd_uefi(&ewrd).is_ok() {
        return Err("UEFI EWRD with four extended profiles accepted");
    }
    let mut fields = vec![7, 1, 2];
    fields.extend([9; 3 * 2 * 5]);
    if Sar::ewrd_acpi(&table(0, &fields)).map(|p| p.len()) != Ok(2) {
        return Err("ACPI EWRD rev0");
    }
    // Linux checks only the minimum UEFI PPAG size per revision class.
    let mut ppag = vec![3, 1, 0, 0, 0];
    ppag.extend([1; 22]);
    ppag.push(0xaa);
    if Ppag::uefi(&ppag).is_err() {
        return Err("UEFI PPAG rev3 at the rev1-4 size was rejected");
    }
    ppag.push(0xbb);
    if Ppag::uefi(&ppag).is_ok() {
        return Err("UEFI PPAG of rev5 size with rev3 accepted");
    }
    Ok(())
}

fn check(f: fn() -> Result<(), &'static str>) -> TestResult {
    f().map_or_else(TestResult::Fail, |()| TestResult::Pass)
}
/// The op mode's BIOS boot configuration (`iwl_bios_setup_step`,
/// `iwl_uefi_get_step_table`, mld ECKV and WPFC) and its scratch flags.
fn boot_config_follows_linux() -> Result<(), &'static str> {
    let mut fake = Fake {
        acpi: vec![
            (Method::Eckv, table(0, &[7, 1])),
            (Method::Dsbr, table(1, &[7, 0x300])),
            (Method::Wpfc, table(0, &[7, 1, 2, 3, 4])),
        ],
        uefi: vec![(name::STEP, Guid::WifiBt, vec![1, 0, 2, 3, 4, 5])],
        ..Fake::default()
    };
    let config = boot_config(&mut fake, mld());
    if config
        != (BootConfig {
            urm_fw_dependent: true,
            urm_permanent: true,
            ext_32khz: true,
            step: [1 | 2 << 8 | 3 << 16 | 4 << 24, 5],
            phy_filters: [1, 2, 3, 4],
        })
        || config.control_flags_ext() != (1 << 4 | 1 << 5 | 1 << 8)
    {
        return Err("mld boot configuration differs from Linux");
    }
    // AX210 (mvm): STEP only; Gen2: nothing.
    let ax210 = Profile {
        ax210: true,
        ..mvm()
    };
    let config = boot_config(&mut fake, ax210);
    if config.step[1] != 5 || config.control_flags_ext() != 0 || config.phy_filters != [0; 4] {
        return Err("AX210 boot configuration differs from mvm/ops.c");
    }
    if boot_config(&mut fake, mvm()) != BootConfig::default() {
        return Err("Gen2 boot configuration read");
    }
    // Discrete Bz (BE200): no DSBR; a STEP revision other than 1 is ignored.
    fake.uefi[0].2[0] = 2;
    let discrete = Profile {
        integrated: false,
        ..mld()
    };
    let config = boot_config(&mut fake, discrete);
    if config.urm_fw_dependent || config.urm_permanent || config.step != [0; 2] {
        return Err("discrete Bz DSBR or bad STEP revision used");
    }
    Ok(())
}
fn smoke_iwl_bios_boot_config_follows_linux() -> TestResult {
    check(boot_config_follows_linux)
}
fn smoke_iwl_bios_uefi_first_only_when_glai_locked() -> TestResult {
    check(uefi_first_only_when_glai_locked)
}
fn smoke_iwl_bios_dsm_cache_and_mld_lari_versions() -> TestResult {
    check(dsm_cache_and_lari)
}
fn smoke_iwl_bios_mvm_lari_masks_and_extension() -> TestResult {
    check(lari_mvm_masks_and_extension)
}
fn smoke_iwl_bios_tas_layouts_and_dmi_block_list() -> TestResult {
    check(tas_layouts_and_block_list)
}
fn smoke_iwl_bios_scalar_tables_follow_linux() -> TestResult {
    check(scalar_tables_follow_linux)
}
fn smoke_iwl_bios_sgom_needs_geo_and_sanitizes() -> TestResult {
    check(sgom_needs_geo_and_sanitizes)
}
fn smoke_iwl_bios_mvm_sar_geo_ppag_layouts() -> TestResult {
    check(mvm_power_layouts)
}
fn smoke_iwl_bios_uefi_ewrd_and_ppag_extents() -> TestResult {
    check(uefi_ewrd_ppag_extents)
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/bios",
    smoke_iwl_bios_uefi_first_only_when_glai_locked
);
kernel_test_in!(
    "drivers/wireless/iwlwifi/bios",
    smoke_iwl_bios_boot_config_follows_linux
);
kernel_test_in!(
    "drivers/wireless/iwlwifi/bios",
    smoke_iwl_bios_dsm_cache_and_mld_lari_versions
);
kernel_test_in!(
    "drivers/wireless/iwlwifi/bios",
    smoke_iwl_bios_mvm_lari_masks_and_extension
);
kernel_test_in!(
    "drivers/wireless/iwlwifi/bios",
    smoke_iwl_bios_tas_layouts_and_dmi_block_list
);
kernel_test_in!(
    "drivers/wireless/iwlwifi/bios",
    smoke_iwl_bios_scalar_tables_follow_linux
);
kernel_test_in!(
    "drivers/wireless/iwlwifi/bios",
    smoke_iwl_bios_sgom_needs_geo_and_sanitizes
);
kernel_test_in!(
    "drivers/wireless/iwlwifi/bios",
    smoke_iwl_bios_mvm_sar_geo_ppag_layouts
);
kernel_test_in!(
    "drivers/wireless/iwlwifi/bios",
    smoke_iwl_bios_uefi_ewrd_and_ppag_extents
);
