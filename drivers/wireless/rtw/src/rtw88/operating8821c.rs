// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/realtek/rtw88/. See LICENSES.md.

//! Parked C21 operating-power preparation. TXAGC layout: rtw8821c.c;
//! RFE power-path substitution: read_efuse; RRSR_INIT_2G: main.h/phy.c.
//! Explicit measured indices replace no measurement with a factory dBm guess.
use super::{
    calibration8821c,
    efuse::Factory8821c,
    firmware_transport::{Error, Io},
    radio8821c,
};
#[cfg(feature = "module")]
#[allow(unused_imports)]
use crate::rtw88::platform::{narf_capabilities, narf_firmware, narf_scheduler, narf_wireless};
#[cfg(any(test, feature = "kernel-test"))]
use alloc::vec::Vec;
use alloc::{format, string::String, sync::Arc};
use narf_capabilities::{Cap, CapError, CapOp, NoopOp, Read};
use narf_firmware::FirmwareBlob;
use narf_wireless::reg::RegulatoryDomain;
type QError = calibration8821c::Error;
fn denied(error: QError) -> Error {
    Error::Calibration8821c(error)
}
const REGISTERS: [u16; 8] = [
    0x1d00, 0x1d04, 0x1d08, 0x1d0c, 0x1d10, 0x1d2c, 0x1d30, 0x1d34,
];
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request {
    pub identity: [u8; 32],
    pub mac: [u8; 6],
    pub filename: String,
    pub host: super::phy8821c::Host,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Info {
    pub indices: [u8; 12],
    pub thermal: u8,
    pub response_rates: u16,
    pub identity: [u8; 32],
    pub host: super::phy8821c::Host,
}
pub(super) fn request(
    calibration: calibration8821c::Request,
    receipt: radio8821c::Info,
) -> Request {
    let mut hash = narf_crypto::sha256::Sha256::new();
    hash.update(b"NARF RTL8821CE parked legacy operating-power v1 ch1/20 RF-A; no station grant");
    hash.update(&calibration.identity);
    hash.update(&[receipt.channel, receipt.bandwidth_mhz]);
    hash.update(&receipt.swing.to_le_bytes());
    // Actual meter/status receipts gate the owner, not stable board identity:
    // one qualified temperature envelope must survive a different valid sample.
    hash.update(b"same-owner completed IQK; current meter in both signed thermal intervals");
    hash.update(b"RF42[17:16]=3; source2000000us conversion then actualRF42[15:10]");
    hash.update(b"explicit measured per-rate indices<=factory CCK/OFDM base; no gain tracking; MCS zero; RRSR15f; closed CR TXPAUSE DMA IRQ");
    for reg in REGISTERS {
        hash.update(&reg.to_le_bytes());
    }
    let m = calibration.mac;
    Request {
        identity: hash.finalize(),
        mac: m,
        filename: format!(
            "rtw88/{}-power-v1-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}.bin",
            calibration.host.family(),
            m[0],
            m[1],
            m[2],
            m[3],
            m[4],
            m[5]
        ),
        host: calibration.host,
    }
}
pub(super) enum Source {
    Registered,
    #[cfg(any(test, feature = "kernel-test"))]
    Verified {
        bytes: Vec<u8>,
        signer: Option<[u8; 32]>,
        cap: Cap<FirmwareBlob, Read>,
    },
}
pub(super) struct Envelope {
    request: Request,
    cap: Cap<FirmwareBlob, Read>,
    calibration: Arc<calibration8821c::Envelope>,
    indices: [u8; 12],
    antenna: i16,
    ceiling: i16,
    peaks: [i16; 14],
    thermal: [u8; 2],
    ht_limit: Option<u8>,
    factory_limits: [u8; 2],
    /// Per-channel-group factory ceilings for groups 0..=4, None if erased.
    group_limits: [Option<[u8; 2]>; 5],
    /// HT20 1S factory ceilings per channel group (`bw40_base[group]`).
    ht_groups: [Option<u8>; 5],
    ht40_groups: [Option<u8>; 5],
    /// 5GHz OFDM factory ceilings per `rtw_get_channel_group` 5GHz group
    /// (`band5::Power5g::ofdm`, path A, txgi factor 1, max index 0x3f).
    band5_groups: [Option<u8>; 14],
    /// HT20 1S factory ceilings per 5GHz group (`band5::Power5g::bw20`,
    /// path A, txgi factor 1, max index 0x3f).
    ht5_groups: [Option<u8>; 14],
    /// HT40 1S factory ceilings per 5GHz group (`band5::Power5g::bw40`,
    /// path A, txgi factor 1, max index 0x3f).
    ht40_5_groups: [Option<u8>; 14],
    /// VHT80 1S factory ceilings per 5GHz group of an 80MHz center
    /// (`band5::Power5g::bw80`, path A, txgi factor 1, max index 0x3f).
    vht80_groups: [Option<u8>; 14],
}
fn factory_limits(factory: &Factory8821c) -> Result<[u8; 2], QError> {
    group_limits(factory, 0) // C21 factor1, channel1 group0, max_power_index0x3f.
}
/// Linux phy.c `rtw_phy_get_2g_tx_power_index` over `rtw_get_channel_group`
/// `group` (0..=4 for 2.4GHz channels 1..13): CCK `cck_base[group]` and 1S
/// OFDM `bw40_base[group] + ofdm_diff`, without erased-cell defaults.
pub(super) fn group_limits(factory: &Factory8821c, group: usize) -> Result<[u8; 2], QError> {
    // Original C21 BTG RFE2/4 substitutes pathB's 2G record for physical RF-A.
    let path = u8::from(matches!(factory.rfe(), 2 | 4));
    let raw = factory.power_path(path).ok_or(QError::Factory)?;
    if group > 4 || raw[group] > 63 || raw[6 + group] > 63 || raw[11] == 255 {
        return Err(QError::Factory);
    }
    let nibble = i16::from(raw[11] & 15);
    let ofdm = i16::from(raw[6 + group]) + if nibble & 8 != 0 { nibble - 16 } else { nibble };
    if ofdm < 0 {
        return Err(QError::Factory);
    }
    Ok([raw[group], ofdm.min(63) as u8])
}
impl Source {
    pub(super) fn load(
        self,
        request: Request,
        factory: &Factory8821c,
        calibration: Arc<calibration8821c::Envelope>,
    ) -> Result<Envelope, Error> {
        let limits = factory_limits(factory).map_err(denied)?;
        struct Decode<'a> {
            request: Request,
            calibration: Arc<calibration8821c::Envelope>,
            limits: &'a [u8; 2],
        }
        impl CapOp<FirmwareBlob, Read> for Decode<'_> {
            type Output = Result<Envelope, Error>;
            fn execute(self, cap: &Cap<FirmwareBlob, Read>) -> Result<Self::Output, CapError> {
                Ok((|| {
                    let view = narf_firmware::view_of(cap).map_err(Error::Firmware)?;
                    Envelope::decode(
                        view.bytes,
                        view.signer,
                        *cap,
                        self.request,
                        self.calibration,
                        *self.limits,
                    )
                })())
            }
        }
        let result = match self {
            Self::Registered => {
                let loader = narf_firmware::trusted_loader_authority()
                    .and_then(|cap| cap.derive::<Read>().ok())
                    .ok_or_else(|| denied(QError::Authority))?;
                let cap =
                    narf_firmware::open(&request.filename, &loader).map_err(Error::Firmware)?;
                cap.invoke(Decode {
                    request,
                    calibration,
                    limits: &limits,
                })
                .map_err(|_| denied(QError::Authority))?
            }
            #[cfg(any(test, feature = "kernel-test"))]
            Self::Verified { bytes, signer, cap } => {
                Envelope::decode(&bytes, signer, cap, request, calibration, limits)
            }
        };
        result.map(|mut e| {
            let path = u8::from(matches!(factory.rfe(), 2 | 4));
            e.ht_limit = factory
                .power_path(path)
                .and_then(|p| super::ht::factory_limit(p, 1, 63));
            e.group_limits = core::array::from_fn(|g| group_limits(factory, g).ok());
            e.ht_groups = core::array::from_fn(|g| {
                factory
                    .power_path(path)
                    .and_then(|p| super::ht::factory_limit_group(p, g, 1, 63))
            });
            e.ht40_groups = core::array::from_fn(|g| {
                factory
                    .power_path(path)
                    .and_then(|p| super::ht::factory_limit_bw40(p, g, 63))
            });
            // rtw8821c_read_efuse substitutes only the 2.4GHz record; 5GHz
            // power always comes from path A.
            e.band5_groups = core::array::from_fn(|g| {
                factory
                    .power_path(0)
                    .and_then(super::band5::Power5g::parse)
                    .and_then(|p| p.ofdm(g, 1))
                    .map(|v| v.min(63))
            });
            e.ht5_groups = core::array::from_fn(|g| {
                factory
                    .power_path(0)
                    .and_then(super::band5::Power5g::parse)
                    .and_then(|p| p.bw20(g, false, 1))
                    .map(|v| v.min(63))
            });
            e.ht40_5_groups = core::array::from_fn(|g| {
                factory
                    .power_path(0)
                    .and_then(super::band5::Power5g::parse)
                    .and_then(|p| p.bw40(g, false, 1))
                    .map(|v| v.min(63))
            });
            e.vht80_groups = core::array::from_fn(|g| {
                factory
                    .power_path(0)
                    .and_then(super::band5::Power5g::parse)
                    .and_then(|p| p.bw80(g, false, 1))
                    .map(|v| v.min(63))
            });
            e
        })
    }
}
impl Envelope {
    pub(super) fn factory_limits(&self) -> [u8; 2] {
        self.factory_limits
    }
    pub(super) fn group_limits(&self, group: usize) -> Option<[u8; 2]> {
        self.group_limits.get(group).copied().flatten()
    }
    pub(super) fn ht_group(&self, group: usize) -> Option<u8> {
        self.ht_groups.get(group).copied().flatten()
    }
    /// Factory 5GHz OFDM index ceiling for one 5GHz channel group.
    pub(super) fn band5_group(&self, group: usize) -> Option<u8> {
        self.band5_groups.get(group).copied().flatten()
    }
    /// Factory 5GHz HT20 1S index ceiling for one 5GHz channel group.
    pub(super) fn ht5_group(&self, group: usize) -> Option<u8> {
        self.ht5_groups.get(group).copied().flatten()
    }
    /// Factory VHT80 1S index ceiling for one 5GHz channel group.
    pub(super) fn vht80_group(&self, group: usize) -> Option<u8> {
        self.vht80_groups.get(group).copied().flatten()
    }
    /// Factory 5GHz HT40 1S index ceiling for one 5GHz channel group.
    pub(super) fn ht40_5_group(&self, group: usize) -> Option<u8> {
        self.ht40_5_groups.get(group).copied().flatten()
    }
    /// Factory HT40 1S index ceiling (`bw40_base[group]`, txgi factor 1).
    pub(super) fn ht40_group(&self, group: usize) -> Option<u8> {
        self.ht40_groups.get(group).copied().flatten()
    }
    pub(super) fn band_facts(&self) -> super::radio8821c::BandFacts {
        self.calibration.band_facts()
    }
    pub(super) fn ht_facts(&self) -> Option<super::ht::Facts> {
        Some(super::ht::Facts {
            hardware: self.calibration.hardware(),
            maximum: self.ht_limit?,
            maximum_2ss: None,
            legacy: self.indices,
            cck: [0; 2],
        })
    }
    pub(super) fn indices(&self) -> [u8; 12] {
        self.indices
    }
    pub(super) fn temperature(&self, value: u8) -> Result<(), Error> {
        self.calibration.temperature(value).map_err(denied)?;
        if (self.thermal[0]..=self.thermal[1]).contains(&value) {
            Ok(())
        } else {
            Err(denied(QError::Thermal))
        }
    }
    fn decode(
        raw: &[u8],
        signer: Option<[u8; 32]>,
        cap: Cap<FirmwareBlob, Read>,
        request: Request,
        calibration: Arc<calibration8821c::Envelope>,
        limits: [u8; 2],
    ) -> Result<Self, Error> {
        cap.invoke(NoopOp).map_err(|_| denied(QError::Authority))?;
        signer.ok_or_else(|| denied(QError::Unsigned))?;
        if raw.len() != 160
            || &raw[..4] != b"N21P"
            || raw[4..8] != [1, 0, 160, 0]
            || raw[8..12] != 160u32.to_le_bytes()
            || raw[12..16] != request.host.header()
            || raw[54..56] != [1, 20]
            || &raw[66..68] != b"US"
            || raw[104..] != [0; 56]
        {
            return Err(denied(QError::Format));
        }
        if raw[16..48] != request.identity || raw[48..54] != request.mac {
            return Err(denied(QError::Identity));
        }
        let signed = |at| i16::from_le_bytes([raw[at], raw[at + 1]]);
        let (antenna, ceiling) = (signed(56), signed(58));
        let indices: [u8; 12] = raw[68..80].try_into().unwrap();
        let mut peaks = [0; 14];
        peaks[0] = signed(60);
        peaks[1] = signed(62);
        for (i, peak) in peaks[2..].iter_mut().enumerate() {
            *peak = signed(80 + 2 * i);
        }
        let thermal = [raw[64], raw[65]];
        if !(0..=128).contains(&antenna)
            || !(-512..=256).contains(&ceiling)
            || peaks.iter().any(|peak| !(-512..=256).contains(peak))
            || peaks[1..].iter().any(|peak| *peak > peaks[0])
            || thermal[0] > thermal[1]
            || thermal[1] > 63
            || indices
                .iter()
                .enumerate()
                .any(|(i, &index)| index > 63 || index > limits[usize::from(i >= 4)])
        {
            return Err(denied(QError::Format));
        }
        Ok(Self {
            request,
            cap,
            calibration,
            indices,
            antenna,
            ceiling,
            peaks,
            thermal,
            ht_limit: None,
            factory_limits: limits,
            group_limits: [None; 5],
            ht_groups: [None; 5],
            ht40_groups: [None; 5],
            band5_groups: [None; 14],
            ht5_groups: [None; 14],
            ht40_5_groups: [None; 14],
            vht80_groups: [None; 14],
        })
    }
    pub(super) fn matches(&self, request: &Request) -> bool {
        &self.request == request
    }
    fn policy(&self, domain: &RegulatoryDomain) -> Result<(), Error> {
        self.calibration.validate(domain).map_err(denied)?;
        if domain.country_code != *b"US" {
            return Err(denied(QError::Policy));
        }
        let mut limit = self.ceiling.min(80);
        let mut covering = false;
        for (i, rule) in domain.rules.iter().enumerate() {
            if rule.freq_start_mhz >= 2422 || rule.freq_end_mhz <= 2402 {
                continue;
            }
            if !super::channel_policy::plain_rule(domain, i, 20) {
                return Err(denied(QError::Policy));
            }
            covering |= rule.freq_start_mhz <= 2402 && rule.freq_end_mhz >= 2422;
            limit = limit.min(i16::from(rule.max_power_dbm) * 4);
        }
        if !covering || self.peaks.iter().any(|&peak| peak + self.antenna > limit) {
            return Err(denied(QError::Policy));
        }
        Ok(())
    }
    pub(super) fn invoke<T>(
        &self,
        policy: &impl Fn() -> Result<RegulatoryDomain, Error>,
        operation: impl FnOnce() -> Result<T, Error>,
    ) -> Result<T, Error> {
        struct Invoke<'a, P, F> {
            envelope: &'a Envelope,
            policy: &'a P,
            operation: F,
        }
        impl<T, P: Fn() -> Result<RegulatoryDomain, Error>, F: FnOnce() -> Result<T, Error>>
            CapOp<FirmwareBlob, Read> for Invoke<'_, P, F>
        {
            type Output = Result<T, Error>;
            fn execute(self, _: &Cap<FirmwareBlob, Read>) -> Result<Self::Output, CapError> {
                Ok((|| {
                    self.envelope.policy(&(self.policy)()?)?;
                    (self.operation)()
                })())
            }
        }
        self.calibration.invoke(policy, || {
            self.cap
                .invoke(Invoke {
                    envelope: self,
                    policy,
                    operation,
                })
                .map_err(|_| denied(QError::Authority))?
        })
    }
    pub(super) async fn prepare(
        &self,
        io: &mut impl Io,
        policy: impl Fn() -> Result<RegulatoryDomain, Error>,
    ) -> Result<Info, Error> {
        crate::rtw88::firmware_transport::enclosed(|op| self.invoke(&policy, op), async {
            io.begin_operating8821c()?;
            let old = io.read32(0x2908).await?;
            if old == u32::MAX {
                return Err(Error::Gone);
            }
            io.write32(0xc90, (0x42 << 20) | (old & 0xcffff) | 0x30000)
                .await
        })
        .await?;
        io.delay_us(13).await;
        io.delay_us(2_000_000).await;
        let thermal =
            crate::rtw88::firmware_transport::enclosed(|op| self.invoke(&policy, op), async {
                let value = io.read32(0x2908).await?;
                if value == u32::MAX {
                    return Err(Error::Gone);
                }
                let thermal = ((value >> 10) & 63) as u8;
                self.calibration.temperature(thermal).map_err(denied)?;
                if !(self.thermal[0]..=self.thermal[1]).contains(&thermal)
                    || io.read32(0x2820).await? & 0xfffff != 0
                    || io.read32(0x1bf0).await? & 0x100ff != 0
                {
                    return Err(denied(QError::Thermal));
                }
                Ok(thermal)
            })
            .await?;
        for (i, reg) in REGISTERS.into_iter().enumerate() {
            let value = if i < 3 {
                u32::from_le_bytes(self.indices[i * 4..i * 4 + 4].try_into().unwrap())
            } else {
                0
            };
            crate::rtw88::firmware_transport::enclosed(|op| self.invoke(&policy, op), async {
                io.write32(reg, value).await?;
                if io.read32(reg).await? != value {
                    return Err(Error::Prerequisite);
                }
                Ok(())
            })
            .await?;
            // Cooperative ownership boundary, not an invented radio settle/done bit.
            narf_scheduler::yield_now().await;
        }
        crate::rtw88::firmware_transport::enclosed(|op| self.invoke(&policy, op), async {
            io.write32(0x440, 0x15f).await?;
            if io.read32(0x440).await? != 0x15f {
                return Err(Error::Prerequisite);
            }
            io.finish_operating8821c()?;
            Ok(Info {
                indices: self.indices,
                thermal,
                response_rates: 0x15f,
                identity: self.request.identity,
                host: self.request.host,
            })
        })
        .await
    }
}
