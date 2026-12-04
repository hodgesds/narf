// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.

//! MLD station start-up shared by the built-in `device::Device` and the
//! module build (`module/pci.rs`): the firmware command-version profile and
//! the post-ALIVE configuration sequence (NVM, chains, coexistence, SoC,
//! scan configuration, device power, MAC and link contexts).
use super::{runtime::Hardware, station_api};

/// Refuse a firmware whose MLD station command versions this driver does not
/// implement (API89 MVM-unified images use their own profile).
pub(super) fn validate_station_profile(hardware: &Hardware) -> Result<(), &'static str> {
    if hardware.is_mvm89() {
        return Ok(());
    }
    for (group, command, version) in [
        (3, 8, 3),
        (3, 9, 8),
        (3, 10, 2),
        (1, 8, 6),
        (5, 0x17, 3),
        (1, 0xc, 5),
    ] {
        if hardware.version(group, command).map(|v| v.0) != Some(version) {
            return Err("unsupported MLD station command version");
        }
    }
    Ok(())
}

/// Read the NVM and send the runtime configuration commands, in the
/// built-in driver's order. Returns the NVM's channels, chains and PHY.
pub(super) async fn configure(
    hardware: &mut Hardware,
    mac: [u8; 6],
) -> Result<station_api::Nvm, &'static str> {
    let nvm_packet = hardware.command(0xc, 2, &[0; 4]).await?;
    let mut nvm = station_api::Nvm::parse(
        hardware.version(0xc, 2).ok_or("missing NVM version")?.1,
        &nvm_packet.payload,
    )?;
    if nvm.phy.ht {
        hardware.check_aggregation_api()?;
    }
    nvm.phy.he &= super::sc_he::native_supported(hardware);
    nvm.phy.native_rates = super::sc_he::rates_version(hardware).unwrap_or(0);
    nvm.phy.eht = nvm.phy.he && hardware.eht_supported();
    nvm.phy.eht_320 = nvm.phy.eht && hardware.eht_320_supported();
    if !nvm.phy.he || !hardware.band_in_rx_supported() {
        nvm.six_channels.clear();
    }
    let mut runtime = hardware.runtime_configuration()?;
    // mvm/power.c iwl_mvm_power_update_device: AX210's POWER_TABLE carries
    // DEVICE_POWER_FLAGS_32K_CLK_VALID_MSK when BIOS ECKV reports the clock.
    if hardware.mvm89_ext_clock_valid() {
        runtime.power[1] |= 0x10;
    }
    hardware
        .command(1, 0x98, &nvm.tx_chains.to_le_bytes())
        .await?;
    crate::future_heap::build(|| hardware.send_bt_init_conf()).await?;
    hardware.command(2, 1, &runtime.soc).await?;
    // mld/fw.c iwl_mld_config_fw (temperature thresholds, cTDP) after SoC
    // latency; mvm/fw.c iwl_mvm_up sends them before device power.
    crate::future_heap::build(|| hardware.thermal_boot()).await?;
    hardware.station_receive_chains(nvm.rx_chains).await?;
    hardware
        .command(1, 0xc, &station_api::scan_config(&nvm))
        .await?;
    hardware.command(1, 0x77, &runtime.power).await?;
    hardware
        .command(3, 8, &station_api::mac(1, mac, None))
        .await?;
    hardware
        .command(3, 9, &station_api::link(1, mac, false, 1, 0, 1))
        .await?;
    // iwl_m{vm,ld} after the init sequence: POST_INIT, PERIODIC.
    hardware.debug_post_init().await;
    Ok(nvm)
}
