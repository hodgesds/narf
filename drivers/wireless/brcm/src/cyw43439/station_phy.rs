// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/broadcom/brcm80211/. See LICENSES.md.

//! Firmware-owned HT20/40 and native-qualified VHT80 admission. Linux brcmfmac/cfg80211.c
//! brcmf_setup_wiphybands, brcmf_update_ht_cap and brcmf_get_assoc_ies.
use super::{channel, get_var, policy::TxGrant, set_var, Error, Fullmac, Station, MAX_REPLY};
use narf_wireless::association::phy::{HtGi, HtWidth, LocalHt, LocalPhy, LocalVht, Offer, Width};

#[derive(Clone, Debug)]
pub(super) struct Capabilities {
    ht: [u8; 26],
    wide: [bool; 2],
    chanspecs: alloc::vec::Vec<u16>,
    vht: Option<([u8; 12], LocalPhy)>,
}
impl Capabilities {
    pub(super) fn vht_body(&self, five: bool) -> Option<[u8; 12]> {
        five.then_some(self.vht).flatten().map(|v| v.0)
    }
    pub(super) fn body(&self, five: bool) -> [u8; 26] {
        let mut ht = self.ht;
        if self.wide[usize::from(five)] {
            ht[0] |= 2 | 64; // SUP_WIDTH_20_40 and SGI40 from actual bw_cap.
        }
        ht
    }
    pub(super) fn prepare(
        &self,
        ies: &[u8],
        channel: u8,
        valid: &[u8],
    ) -> Result<Option<Profile>, Error> {
        let Elements {
            ht,
            operation,
            vht,
            vht_operation,
        } = elements(ies)?;
        if ht.is_none() && operation.is_none() {
            if vht.is_some() || vht_operation.is_some() {
                return Err(Error::Malformed);
            }
            return Ok(None);
        }
        let mut profile = Profile {
            ht: self.ht,
            channel: channel::Operating::twenty(channel).ok_or(Error::Unsupported)?,
            vht: None,
            offer: None,
            fallback: None,
            fallback80: None,
            basic: 0,
        };
        profile.ap(ies)?;
        let ht = ht.ok_or(Error::Unsupported)?;
        let operation = operation.ok_or(Error::Unsupported)?;
        if self.wide[usize::from(channel > 14)]
            && ht[0] & 2 != 0
            && ht[1] & 0x40 == 0
            && operation[1] & 4 != 0
        {
            let secondary = match operation[1] & 3 {
                1 => channel.checked_add(4),
                3 => channel.checked_sub(4),
                _ => None,
            };
            if let Some(occupied) = secondary
                .filter(|ch| valid.contains(ch))
                .and_then(|ch| channel::Operating::forty(channel, ch))
            {
                if self.chanspecs.contains(&occupied.chanspec()) {
                    profile.channel = occupied;
                    profile.ht = self.body(channel > 14);
                    profile.fallback = Some(occupied);
                }
            }
        }
        if channel > 14 {
            if let Some((vht, local)) = self.vht {
                let offer = Offer::from_elements(local, ies, channel)
                    .map_err(|_| Error::Unsupported)?
                    .ok_or(Error::Unsupported)?;
                if offer.vht().is_some() {
                    profile.vht = Some(vht);
                    profile.offer = Some(offer);
                    profile.ht = self.body(true);
                    profile.basic = legacy_rates(ies)?.1;
                    let usable = |occupied: &channel::Operating| {
                        occupied
                            .channels()
                            .into_iter()
                            .flatten()
                            .all(|ch| valid.contains(&ch))
                            && self.chanspecs.contains(&occupied.chanspec())
                    };
                    if offer.width() == Width::Eighty {
                        if let Some(occupied) =
                            channel::Operating::eighty(channel, offer.center_channel())
                        {
                            if usable(&occupied) {
                                profile.channel = occupied;
                            }
                        }
                    }
                    // Only a wide_phy local VHT160 profile negotiates a
                    // contiguous 160 MHz offer (never 80+80); the firmware
                    // must report that exact D11AC 160 chanspec and every
                    // quarter must be valid. Its primary80 is the first
                    // fallback, else the 40/20 one.
                    if offer.width() == Width::OneSixty && !offer.discontiguous() {
                        let wide = channel::Operating::one_sixty(channel, offer.center_channel());
                        let primary80 = wide.and_then(channel::Operating::primary80).filter(usable);
                        match wide.filter(usable) {
                            Some(occupied) => {
                                profile.channel = occupied;
                                profile.fallback80 = primary80;
                            }
                            None => {
                                if let Some(occupied) = primary80 {
                                    profile.channel = occupied;
                                }
                            }
                        }
                    }
                }
            }
        }
        Ok(Some(profile))
    }
}

#[derive(Clone, Copy, Debug)]
pub(super) struct Profile {
    ht: [u8; 26],
    pub(super) channel: channel::Operating,
    vht: Option<[u8; 12]>,
    offer: Option<Offer>,
    fallback: Option<channel::Operating>,
    /// A 160 MHz join's primary80, tried before the 40/20 fallback.
    fallback80: Option<channel::Operating>,
    basic: u16,
}
impl Profile {
    pub(super) fn narrow(mut self) -> Self {
        if let Some(primary80) = self.fallback80.take() {
            self.channel = primary80;
            return self;
        }
        self.channel = if self.channel.width() >= 80 {
            self.fallback.unwrap_or_else(|| {
                channel::Operating::twenty(self.channel.primary).expect("validated primary")
            })
        } else {
            channel::Operating::twenty(self.channel.primary).expect("validated primary")
        };
        if self.vht.is_none() && self.channel.width() == 20 {
            self.ht[0] &= !(2 | 64);
        }
        self
    }
    pub(super) fn vht(self) -> bool {
        self.vht.is_some()
    }
    fn ap(self, ies: &[u8]) -> Result<(), Error> {
        let Elements { ht, operation, .. } = elements(ies)?;
        let ht = ht.ok_or(Error::Unsupported)?;
        let operation = operation.ok_or(Error::Unsupported)?;
        if operation[0] != self.channel.primary
            || operation[1] & 3 == 2
            || operation[1] & 0xf0 != 0
            || ht[3] == 0
            || ht[2] & 0xe0 != 0
            || ht[0] & 12 == 8
            || operation[6..16]
                .iter()
                .zip(&self.ht[3..13])
                .any(|(required, local)| required & !local != 0)
            || operation[16..].iter().any(|byte| *byte != 0)
            || narf_wireless::wmm::Parameters::parse(ies)
                .map_err(|_| Error::Malformed)?
                .is_none()
        {
            return Err(Error::Unsupported);
        }
        if let Some(secondary) = self.channel.secondary {
            let offset = if secondary > self.channel.primary {
                1
            } else {
                3
            };
            if ht[0] & 2 == 0 || ht[1] & 0x40 != 0 || operation[1] & 7 != (4 | offset) {
                return Err(Error::Unsupported);
            }
        }
        if let Some(offer) = self.offer {
            let selected = offer
                .response_elements(ies)
                .map_err(|_| Error::Unsupported)?;
            if selected.vht().is_none()
                || selected.ht().operation().primary() != self.channel.primary
                || self
                    .channel
                    .constituents()
                    .into_iter()
                    .flatten()
                    .any(|ch| !selected.occupied_channels().contains(&ch))
            {
                return Err(Error::Unsupported);
            }
        }
        Ok(())
    }
    fn request(self, ies: &[u8]) -> Result<(), Error> {
        let Elements {
            ht,
            operation,
            vht,
            vht_operation,
        } = elements(ies)?;
        let ht = ht.ok_or(Error::Unsupported)?;
        // Firmware can retain its physical HT40 capability in a constrained
        // VHT20 request or narrow that HT width to20. Both are source-bounded;
        // the exact native bw_cap/current chanspec proves actual operation.
        // At40/80, a20-only request cannot authorize the selected geometry.
        let mut narrow_ht = self.ht;
        narrow_ht[0] &= !(2 | 64);
        let first = ht[0] & !12;
        let width_admitted = first == self.ht[0]
            || self.vht.is_some() && self.channel.width() == 20 && first == narrow_ht[0];
        // Firmware may select SMPS; it cannot invent chains or optional PHY.
        if operation.is_some()
            || !width_admitted
            || ht[0] & 12 == 8
            || ht[1..] != self.ht[1..]
            || narf_wireless::wmm::Parameters::parse(ies).is_err()
        {
            return Err(Error::Unsupported);
        }
        match (self.vht, vht) {
            (Some(expected), Some(actual)) => {
                if vht_operation.is_some()
                    || actual[..6] != expected[..6]
                    || actual[8..10] != expected[8..10]
                    || u16::from_le_bytes(actual[6..8].try_into().unwrap()) & 0xe000 != 0
                    || u16::from_le_bytes(actual[10..12].try_into().unwrap()) & 0xe000 != 0
                {
                    return Err(Error::Unsupported);
                }
                if legacy_rates(ies)?.0 & self.basic != self.basic {
                    return Err(Error::Unsupported);
                }
            }
            (None, None) => {}
            _ => return Err(Error::Unsupported),
        }
        let mut rest = ies;
        while !rest.is_empty() {
            let length = 2 + usize::from(rest[1]); // Validated by elements().
            if rest[..length] == narf_wireless::wmm::INFORMATION {
                return Ok(());
            }
            rest = &rest[length..];
        }
        Err(Error::Unsupported)
    }
}

fn legacy_rates(mut ies: &[u8]) -> Result<(u16, u16), Error> {
    let (mut supported, mut basic, mut first, mut extended) = (0u16, 0u16, false, false);
    while !ies.is_empty() {
        let id = *ies.first().ok_or(Error::Malformed)?;
        let end = 2 + usize::from(*ies.get(1).ok_or(Error::Malformed)?);
        let body = ies.get(2..end).ok_or(Error::Malformed)?;
        if matches!(id, 1 | 50) {
            if body.is_empty() || id == 1 && (first || body.len() > 8) || id == 50 && extended {
                return Err(Error::Malformed);
            }
            if id == 1 {
                first = true;
            } else {
                extended = true;
            }
            for rate in body {
                if matches!(*rate, 254 | 255) {
                    continue;
                }
                let index = [12, 18, 24, 36, 48, 72, 96, 108]
                    .iter()
                    .position(|r| *r == rate & 127)
                    .ok_or(Error::Unsupported)?;
                supported |= 1 << index;
                if rate & 128 != 0 {
                    basic |= 1 << index;
                }
            }
        }
        ies = &ies[end..];
    }
    if !first || supported == 0 {
        return Err(Error::Unsupported);
    }
    Ok((supported, basic))
}

struct Elements<'a> {
    ht: Option<&'a [u8]>,
    operation: Option<&'a [u8]>,
    vht: Option<&'a [u8]>,
    vht_operation: Option<&'a [u8]>,
}
fn elements(mut ies: &[u8]) -> Result<Elements<'_>, Error> {
    if ies.len() > 2048 {
        return Err(Error::Malformed);
    }
    let (mut ht, mut operation, mut vht, mut vht_operation) = (None, None, None, None);
    while !ies.is_empty() {
        let header = ies.get(..2).ok_or(Error::Malformed)?;
        let end = 2 + usize::from(header[1]);
        let body = ies.get(2..end).ok_or(Error::Malformed)?;
        match header[0] {
            45 if body.len() == 26 && ht.is_none() => ht = Some(body),
            61 if body.len() == 22 && operation.is_none() => operation = Some(body),
            191 if body.len() == 12 && vht.is_none() => vht = Some(body),
            192 if body.len() == 5 && vht_operation.is_none() => vht_operation = Some(body),
            45 | 61 | 191 | 192 => return Err(Error::Malformed),
            _ => {}
        }
        ies = &ies[end..];
    }
    Ok(Elements {
        ht,
        operation,
        vht,
        vht_operation,
    })
}

/// Linux `brcmf_update_vht_cap` beamforming bits from the native
/// `txbf_bfe_cap`/`txbf_bfr_cap` replies (`BRCMF_TXBF_{SU,MU}_{BFE,BFR}_CAP`
/// are bits 0/1) and the native `txstreams` count.
pub(super) fn beamforming_capability(bfe: u32, bfr: u32, txstreams: u32) -> u32 {
    const SU_BEAMFORMER: u32 = 1 << 11;
    const SU_BEAMFORMEE: u32 = 1 << 12;
    const BEAMFORMEE_STS_SHIFT: u32 = 13;
    const SOUNDING_DIMENSIONS_SHIFT: u32 = 16;
    const MU_BEAMFORMER: u32 = 1 << 19;
    const MU_BEAMFORMEE: u32 = 1 << 20;
    const VHT_MRQ_MFB: u32 = 3 << 26;
    let (bfe, bfr) = (bfe & 3, bfr & 3);
    let mut cap = 0;
    if bfe & 1 != 0 {
        cap |= SU_BEAMFORMEE;
    }
    if bfe & 2 != 0 {
        cap |= MU_BEAMFORMEE;
    }
    if bfr & 1 != 0 {
        cap |= SU_BEAMFORMER;
    }
    if bfr & 2 != 0 {
        cap |= MU_BEAMFORMER;
    }
    if (bfe != 0 || bfr != 0) && txstreams > 1 {
        cap |=
            2 << BEAMFORMEE_STS_SHIFT | (txstreams - 1) << SOUNDING_DIMENSIONS_SHIFT | VHT_MRQ_MFB;
    }
    cap
}

pub(super) async fn probe<R: Fullmac>(runtime: &mut R) -> Result<Option<Capabilities>, Error> {
    async fn optional<R: Fullmac>(runtime: &mut R, name: &str) -> Result<Option<u32>, Error> {
        match get_var(runtime, name, 4).await {
            Ok(bytes) if bytes.len() == 4 => {
                Ok(Some(u32::from_le_bytes(bytes.try_into().unwrap())))
            }
            Ok(_) => Err(Error::Malformed),
            Err(Error::Firmware(_)) => Ok(None),
            Err(error) => Err(error),
        }
    }
    // BCM43602/CYW43439 keep the 3-chain/3-stream/80 MHz bounds exactly.
    let wide_phy = runtime.wide_phy();
    let mode = optional(runtime, "nmode").await?.unwrap_or(0);
    let vhtmode = if R::VHT80 && R::BAND_5GHZ {
        optional(runtime, "vhtmode").await?.unwrap_or(0)
    } else {
        0
    };
    let mut available = [0u32; 2];
    // Discover before narrowing; a configured20MHz cap is not the original
    // firmware capability. Linux brcmf_get_bwcap queries each explicit band.
    for band in if R::BAND_5GHZ {
        &[2u32, 1][..]
    } else {
        &[2u32][..]
    } {
        let mut query = b"bw_cap\0".to_vec();
        query.extend_from_slice(&band.to_le_bytes());
        if mode == 0 && !R::BAND_5GHZ {
            break;
        }
        let reply = runtime
            .command(super::Direction::Get, 262, &query, 4)
            .await?;
        if reply.len() != 4 {
            return Err(Error::Malformed);
        }
        let value = u32::from_le_bytes(reply.try_into().unwrap());
        if value & 1 == 0 || value & !15 != 0 {
            return Err(Error::Unsupported);
        }
        available[usize::from(*band == 1)] = value;
    }
    let mut chanspecs = alloc::vec::Vec::new();
    // A firmware-reported 5 GHz D11AC 160 MHz chanspec (band 0xc000, bw
    // 0x2800) whose primary decodes; capability only, never a join plan.
    let mut reported160 = false;
    if mode != 0 && available.iter().any(|cap| cap & 2 != 0) {
        // brcmf_chanspec_list is count:u32 followed by chanspec:u32 rows.
        // The native response, not an HT/chip alias, qualifies exact40MHz
        // primary/secondary pairs. Unsupported queries retain20MHz.
        // Source BRCMF_DCMD_MEDLEN1536, hence at most383 u32 entries.
        match get_var(runtime, "chanspecs", 1536).await {
            Ok(reply) => {
                let count = super::le32(&reply, 0)? as usize;
                let end = count
                    .checked_mul(4)
                    .and_then(|n| n.checked_add(4))
                    .ok_or(Error::Malformed)?;
                if count > 383 || end > reply.len() || reply[end..].iter().any(|b| *b != 0) {
                    return Err(Error::Malformed);
                }
                for row in reply[4..end].chunks_exact(4) {
                    let value = u32::from_le_bytes(row.try_into().unwrap());
                    let value = u16::try_from(value).map_err(|_| Error::Malformed)?;
                    reported160 |= wide_phy
                        && value & 0xf800 == 0xe800
                        && channel::primary(value, 0).is_some();
                    if let Some(occupied) = channel::Operating::decode40(value).or_else(|| {
                        (R::VHT80 && vhtmode != 0)
                            .then(|| channel::Operating::decode80(value))
                            .flatten()
                            .or_else(|| {
                                // 160 MHz operation only on a wide_phy chip
                                // whose original 5 GHz bw_cap has the 160 bit.
                                (R::VHT80 && vhtmode != 0 && wide_phy && available[1] & 8 != 0)
                                    .then(|| channel::Operating::decode160(value))
                                    .flatten()
                            })
                    }) {
                        if (occupied.primary <= 14 || R::BAND_5GHZ) && !chanspecs.contains(&value) {
                            chanspecs.push(value);
                        }
                    }
                }
            }
            Err(Error::Firmware(_)) => {}
            Err(error) => return Err(error),
        }
    }
    // WLC_UP and scans remain constrained20MHz. A later fully authorized
    // association sets/readbacks the selected width under its occupied grant.
    for band in if R::BAND_5GHZ {
        &[2u32, 1][..]
    } else if mode != 0 {
        &[2u32][..]
    } else {
        &[][..]
    } {
        let mut cap = [0; 8];
        cap[..4].copy_from_slice(&band.to_le_bytes());
        cap[4..].copy_from_slice(&1u32.to_le_bytes());
        set_var(runtime, "bw_cap", &cap).await?;
        let mut query = b"bw_cap\0".to_vec();
        query.extend_from_slice(&band.to_le_bytes());
        if runtime
            .command(super::Direction::Get, 262, &query, 4)
            .await?
            .as_slice()
            != 1u32.to_le_bytes()
        {
            return Err(Error::Unsupported);
        }
    }
    if mode == 0 {
        return Ok(None);
    }
    let Some(chains) = optional(runtime, "rxchain").await? else {
        return Ok(None);
    };
    // Even an unavailable RX-chain query cannot undo the20MHz firmware cap
    // above. No guessed fallback chain count or device alias grants HT.
    if chains == 0 || chains & !(if wide_phy { 15 } else { 7 }) != 0 {
        return Err(Error::Unsupported);
    }
    let mut ht = [0; 26];
    ht[0] = 32; // SGI20, no HT40; source capability shape.
    ht[1] = 16; // DSSS/CCK in40 capability does not enable40MHz.
    ht[2] = 31; // Source64K A-MPDU factor,16us density; firmware owns BA/RX.
    ht[3..3 + chains.count_ones() as usize].fill(255);
    ht[15] = 1; // TX MCS defined/equal RX, as brcmf_update_ht_cap.
    let wide = [false, true].map(|five| {
        available[usize::from(five)] & 2 != 0
            && chanspecs.iter().any(|value| {
                (*value & 0xc000 != 0) == five && channel::Operating::decode40(*value).is_some()
            })
    });
    let vht = if R::VHT80
        && R::BAND_5GHZ
        && vhtmode != 0
        && wide[1]
        && available[1] & 7 == 7
        && chanspecs
            .iter()
            .any(|c| channel::Operating::decode80(*c).is_some())
    {
        match optional(runtime, "txstreams").await? {
            Some(tx) if (1..=if wide_phy { 4 } else { 3 }).contains(&tx) => {
                let map = |count: u32| {
                    (0..count).fold(0xffffu16, |m, i| (m & !(3 << (i * 2))) | (2 << (i * 2)))
                };
                let mut rx = [0; 10];
                rx[..chains.count_ones() as usize].fill(255);
                let mut tx_mcs = [0; 10];
                tx_mcs[..tx as usize].fill(255);
                let local_ht = LocalHt::new(
                    rx,
                    tx_mcs,
                    HtWidth::TwentyForty,
                    HtGi {
                        rx20: true,
                        tx20: true,
                        rx40: true,
                        tx40: true,
                    },
                    3,
                    7,
                )
                .map_err(|_| Error::Unsupported)?;
                let local_vht = LocalVht::new(map(chains.count_ones()), map(tx), true, true, 0)
                    .map_err(|_| Error::Unsupported)?;
                // Linux brcmf_setup_wiphybands queries both optional native
                // beamforming iovars under vhtmode; an unsupported query is
                // zero. Firmware owns sounding/steering; this only reports
                // the capability its own association request carries.
                let bfe = optional(runtime, "txbf_bfe_cap").await?.unwrap_or(0);
                let bfr = optional(runtime, "txbf_bfr_cap").await?.unwrap_or(0);
                // brcmf_update_vht_cap: SUPP_CHAN_WIDTH_160 + SHORT_GI_160
                // from the original 5 GHz bw_cap 160 bit. The negotiation
                // profile is then VHT160, so a contiguous 160 MHz offer can
                // select 160 MHz operation (prepare); 43602/CYW stay VHT80.
                let with160 = wide_phy && available[1] & 8 != 0 && reported160;
                let local_vht = if with160 {
                    local_vht.with_160mhz(true, true)
                } else {
                    local_vht
                };
                let mut body = local_vht.capability_body();
                let cap = u32::from_le_bytes(body[..4].try_into().unwrap())
                    | beamforming_capability(bfe, bfr, tx);
                body[..4].copy_from_slice(&cap.to_le_bytes());
                let local = if with160 {
                    LocalPhy::vht160(local_ht, local_vht)
                } else {
                    LocalPhy::vht80(local_ht, local_vht)
                };
                Some((body, local.map_err(|_| Error::Unsupported)?))
            }
            None => None,
            Some(_) => return Err(Error::Unsupported),
        }
    } else {
        None
    };
    Ok(Some(Capabilities {
        ht,
        wide,
        chanspecs,
        vht,
    }))
}

impl<R: Fullmac> Station<R> {
    pub(super) async fn verify_phy(
        &mut self,
        grant: TxGrant,
        peer: [u8; 6],
        channel: u8,
        profile: Profile,
    ) -> Result<(), Error> {
        if self.tx_get(grant, 23, &[], 6).await?.as_slice() != peer {
            return Err(Error::Malformed);
        }
        let actual = self.tx_query(grant, "chanspec", 4).await?;
        if actual.as_slice() != u32::from(profile.channel.chanspec()).to_le_bytes() {
            return Err(Error::Unsupported);
        }
        let info = self.tx_query(grant, "assoc_info", 8).await?;
        if info.len() != 8 {
            return Err(Error::Malformed);
        }
        let request = u32::from_le_bytes(info[..4].try_into().unwrap()) as usize;
        let response = u32::from_le_bytes(info[4..].try_into().unwrap()) as usize;
        if !(2..=MAX_REPLY).contains(&request) || !(2..=MAX_REPLY).contains(&response) {
            return Err(Error::Malformed);
        }
        let request_ies = self.tx_query(grant, "assoc_req_ies", request).await?;
        if request_ies.len() != request {
            return Err(Error::Malformed);
        }
        profile.request(&request_ies)?;
        let response_ies = self.tx_query(grant, "assoc_resp_ies", response).await?;
        if response_ies.len() != response {
            return Err(Error::Malformed);
        }
        if profile.vht.is_some()
            && legacy_rates(&response_ies)?.1 & !legacy_rates(&request_ies)?.0 != 0
        {
            return Err(Error::Unsupported);
        }
        if profile.channel.primary != channel {
            return Err(Error::Malformed);
        }
        profile.ap(&response_ies)
    }

    pub(super) async fn configure_width(
        &mut self,
        grant: TxGrant,
        occupied: channel::Operating,
    ) -> Result<(), Error> {
        if occupied.width() > 20 {
            // cfg80211::brcmf_construct_chaninfo queries per_chan_info on
            // each20MHz constituent. Index0 uses the plain iovar (fwil.c).
            // Never discard a firmware-only passive/radar/invalid restriction.
            for channel in occupied.channels().into_iter().flatten() {
                let mut query = b"per_chan_info\0".to_vec();
                query.extend_from_slice(
                    &u32::from(channel::encode20(channel).ok_or(Error::Unsupported)?).to_le_bytes(),
                );
                let reply = self.tx_get(grant, 262, &query, 4).await?;
                let flags = super::le32(&reply, 0)?;
                let expected = 3 | if channel > 14 { 4 } else { 0 }; // VALID_HW, VALID_SW, BAND_5G.
                if reply.len() != 4 || flags != expected {
                    return Err(Error::Unsupported);
                }
            }
        }
        let band = if occupied.primary <= 14 { 2u32 } else { 1u32 };
        // WLC_BW_CAP_160MHZ / _80MHZ / _40MHZ / _20MHZ.
        let width = match occupied.width() {
            160 => 15u32,
            80 => 7u32,
            40 => 3,
            _ => 1,
        };
        let mut cap = [0; 8];
        cap[..4].copy_from_slice(&band.to_le_bytes());
        cap[4..].copy_from_slice(&width.to_le_bytes());
        self.tx_var(grant, "bw_cap", &cap).await?;
        let mut query = b"bw_cap\0".to_vec();
        query.extend_from_slice(&band.to_le_bytes());
        if self.tx_get(grant, 262, &query, 4).await?.as_slice() != width.to_le_bytes() {
            return Err(Error::Unsupported);
        }
        Ok(())
    }
}
