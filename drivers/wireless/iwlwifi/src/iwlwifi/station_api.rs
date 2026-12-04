// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.

//! MLD firmware commands used for a single station link.
//! Layouts: Linux iwlwifi fw/api/{mac-cfg,phy-ctxt,nvm-reg}.h.

use super::boot_context::{put16, put32};
use alloc::vec::Vec;

const CHANNELS: [u8; 51] = [
    1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 36, 40, 44, 48, 52, 56, 60, 64, 68, 72, 76, 80,
    84, 88, 92, 96, 100, 104, 108, 112, 116, 120, 124, 128, 132, 136, 140, 144, 149, 153, 157, 161,
    165, 169, 173, 177, 181,
];

pub fn channel_index(channel: u8) -> Option<usize> {
    CHANNELS.iter().position(|&ch| ch == channel)
}

#[derive(Debug)]
pub struct Nvm {
    pub tx_chains: u32,
    pub rx_chains: u32,
    pub channels: Vec<u8>,
    /// Valid, explicitly band-qualified NVM tail channels, never numeric
    /// aliases of the first51 legacy entries.
    pub(super) six_channels: Vec<super::native_band::Channel>,
    pub phy: super::ht_vht::Local,
    /// Actual NVM_MAC_SKU_FLAGS_802_11AX_ENABLED, not a PCI inference.
    pub he: bool,
}

impl Nvm {
    /// Versions 4/5 share the header and the first 51 channel profiles.
    /// Keep the6GHz tail separately and select it only with an explicit
    /// frequency/band-qualified request.
    pub fn parse(version: u8, bytes: &[u8]) -> Result<Self, &'static str> {
        let capacity = match version {
            4 => 110,
            5 => 115,
            _ => return Err("unsupported NVM response version"),
        };
        if bytes.len() != 28 + capacity * 4 {
            return Err("invalid NVM response length");
        }
        let count = u32::from_le_bytes(bytes[24..28].try_into().unwrap()) as usize;
        if count > capacity {
            return Err("invalid NVM channel count");
        }
        let tx_chains = u32::from_le_bytes(bytes[12..16].try_into().unwrap()) & 3;
        let rx_chains = u32::from_le_bytes(bytes[16..20].try_into().unwrap()) & 3;
        if tx_chains == 0 || rx_chains == 0 {
            return Err("NVM has no usable antennas");
        }
        let flags: Vec<u32> = bytes[28..]
            .chunks_exact(4)
            .take(count)
            .map(|bytes| u32::from_le_bytes(bytes.try_into().unwrap()))
            .collect();
        let channels = CHANNELS
            .into_iter()
            .take(count)
            .enumerate()
            .filter_map(|(i, channel)| (flags[i] & 1 != 0).then_some(channel))
            .collect();
        Ok(Self {
            tx_chains,
            rx_chains,
            channels,
            six_channels: flags
                .iter()
                .enumerate()
                .skip(51)
                .filter_map(|(index, flags)| {
                    (*flags & 1 != 0)
                        .then(|| super::native_band::Channel::six(1 + 4 * (index - 51) as u8))
                        .flatten()
                })
                .collect(),
            phy: super::ht_vht::Local::from_nvm(
                u32::from_le_bytes(bytes[8..12].try_into().unwrap()),
                tx_chains,
                rx_chains,
            )
            .with_nvm_channels(&flags),
            he: u32::from_le_bytes(bytes[8..12].try_into().unwrap()) & (1 << 4) != 0,
        })
    }
}

pub fn mac(action: u32, address: [u8; 6], aid: Option<u16>) -> [u8; 52] {
    let mut out = [0; 52];
    put32(&mut out, 4, action);
    put32(&mut out, 8, 5); // BSS station
    out[12..18].copy_from_slice(&address);
    put32(&mut out, 20, (1 << 1) | (1 << 2) | (1 << 3) | (1 << 4));
    if let Some(aid) = aid {
        out[36] = 1;
        put16(&mut out, 40, aid);
    }
    out
}

pub fn phy(action: u32, channel: u8) -> [u8; 32] {
    let mut out = [0; 32];
    put32(&mut out, 4, action);
    put32(&mut out, 8, channel as u32);
    out[12] = u8::from(channel <= 14); // PHY_BAND_24=1, PHY_BAND_5=0
    out[28] = 4; // unused secondary control channel, opposite primary
    out
}
pub(super) fn phy_channel(action: u32, channel: super::native_band::Channel) -> [u8; 32] {
    let mut body = phy(action, channel.number);
    body[12] = channel.band as u8;
    body
}

pub fn link(
    action: u32,
    address: [u8; 6],
    active: bool,
    channel: u8,
    beacon_interval: u16,
    dtim: u8,
) -> [u8; 208] {
    let mut out = [0; 208];
    put32(&mut out, 0, action);
    put32(&mut out, 12, if active { 0 } else { u32::MAX });
    out[16..22].copy_from_slice(&address);
    if action == 2 {
        put32(&mut out, 24, 0x1f);
    } // active, rates, protection, QoS, beacon timing
    put32(&mut out, 28, u32::from(active));
    put32(&mut out, 36, if channel <= 14 { 0xf } else { 0 });
    put32(&mut out, 40, 0x15); // mandatory OFDM 6/12/24 Mbps
    put32(&mut out, 48, 1); // short slot
    for ac in 0..5 {
        let p = 60 + 8 * ac;
        put16(&mut out, p, 15);
        put16(&mut out, p + 2, 1023);
        out[p + 4] = 3; // AIFSN
    }
    put32(&mut out, 136, beacon_interval as u32);
    put32(&mut out, 140, beacon_interval as u32 * dtim.max(1) as u32);
    out
}
pub(super) fn link_channel(
    action: u32,
    address: [u8; 6],
    active: bool,
    channel: super::native_band::Channel,
    beacon_interval: u16,
    dtim: u8,
) -> [u8; 208] {
    let mut body = link(
        action,
        address,
        active,
        channel.number,
        beacon_interval,
        dtim,
    );
    if channel.band == super::native_band::Band::Six {
        put32(&mut body, 36, 0);
    }
    body
}

pub fn peer(address: [u8; 6]) -> [u8; 104] {
    let mut out = [0; 104];
    out[8..14].copy_from_slice(&address);
    out[16..22].copy_from_slice(&address);
    // Station/link ID 0, type PEER=0. Negotiated PHY fields are applied later.
    out
}

pub fn scan_config(nvm: &Nvm) -> [u8; 12] {
    let mut out = [0; 12];
    put32(&mut out, 4, nvm.tx_chains);
    put32(&mut out, 8, nvm.rx_chains);
    out
}

/// Required post-INIT_COMPLETE defaults for the station profile (device
/// power save under the default balanced power scheme, ps.rs). Linux:
/// fw/init.c, mld/power.c and cfg/{ax210,bz,sc}.c; `BT_CONFIG` is built
/// by coex.rs.
/// Choose by the PCI configuration, since BE200 uses the discrete GL
/// configuration while Sc uses the integrated configuration despite both
/// having Bz-format RFH completions.
#[derive(Debug)]
pub struct RuntimeConfiguration {
    pub soc: [u8; 8],
    pub power: [u8; 4],
}

pub fn runtime_configuration(
    device: u16,
    coexistence_version: u8,
    soc_version: u8,
    power_version: u8,
) -> Result<RuntimeConfiguration, &'static str> {
    if coexistence_version != 6 || soc_version != 2 || power_version != 7 {
        return Err("unsupported firmware runtime configuration API");
    }
    // DISCRETE=bit 0, LOW_LATENCY=bit 1, LTR delay=bits 2..3.
    let (flags, latency) = match device {
        0x2725 => (1, 500),                       // Ty, discrete AX210.
        0x51f0 | 0x54f0 => (2 | (2 << 2), 12000), // So, long-latency CNVi.
        0x7e40 => (0, 0),                         // Ma uses the firmware's default latency.
        0x272b => (1 | 2, 12000),                 // GL/BE200, discrete; no CNVi LTR delay.
        0x6e70 | 0x9327 | 0xd240 | 0xd340 | 0xe340 | 0xe440 => (2 | (2 << 2), 12000),
        _ => return Err("unsupported firmware runtime PCI configuration"),
    };
    // Ty/So/Ma (AX210/AX211) run Linux's mvm op-mode, GL/Sc run mld. Both
    // enable device power save outside CAM (mvm/power.c
    // iwl_mvm_power_update_device, mld/power.c iwl_mld_update_device_power).
    let op = if matches!(device, 0x2725 | 0x51f0 | 0x54f0 | 0x7e40) {
        super::ps::OpMode::Mvm
    } else {
        super::ps::OpMode::Mld
    };
    let mut out = RuntimeConfiguration {
        soc: [0; 8],
        power: super::ps::device_power(
            op,
            super::ps::POWER_SCHEME,
            false,
            false,
            power_version,
            false,
        ),
    };
    put32(&mut out.soc, 0, flags);
    put32(&mut out.soc, 4, latency);
    Ok(out)
}

/// REDUCE_TX_POWER_CMD v10/v11, link 0. Firmware takes eighth-dBm
/// units and applies this ceiling in addition to its regulatory limits.
pub fn tx_power(version: u8, dbm: i8) -> Result<alloc::vec::Vec<u8>, &'static str> {
    if matches!(version, 5 | 8) {
        return super::gen3_wire::power(version, dbm, false);
    }
    let length = match version {
        10 => 108,
        11 => 116,
        _ => return Err("unsupported TX power command"),
    };
    let mut body = alloc::vec![0; length];
    body[8..10].copy_from_slice(&(i16::from(dbm) * 8).to_le_bytes());
    Ok(body)
}
