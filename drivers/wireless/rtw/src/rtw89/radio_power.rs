// SPDX-License-Identifier: GPL-2.0-only OR BSD-3-Clause
// SPDX-FileCopyrightText: NARF contributors

// Linux driver family: drivers/net/wireless/realtek/rtw89/. See LICENSES.md.
//! Exact B fixed WW 2.4/5GHz 20/40/80MHz power *configuration*, and the
//! RTL8852A variant of the same program from its static TX-power tables
//! (`radio_power/tables_a.rs`, `rtw8852a_table.c`), never a dBm
//! authorization.
//! Final measured peaks and current host policy independently gate emission.
use super::operating_channel::{Profile, Width};
use super::{
    radio_assets::{Assets, Element},
    rfk::{Error, Interface},
};
#[path = "operating_power_defaults.rs"]
mod channels;
#[path = "radio_power/defaults.rs"]
mod defaults;
#[path = "radio_power/recipe.rs"]
mod recipe;
#[path = "radio_power/tables_a.rs"]
mod tables_a;
pub(super) const RECIPE: [u8; 32] = recipe::RECIPE;
/// Which chip's static TX-power tables back a [`Plan`]: B
/// (`rtw8852b_table.c`, the frozen `channels`/`defaults` rows) or A
/// (`rtw8852a_table.c`, [`tables_a`]). The firmware-element override path
/// (TXPWR element ids 9/10/11/13/14) is shared; only the static fallback
/// and the shape step differ (A has no `set_tx_shape`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum Chip {
    #[default]
    B,
    A,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Plan {
    channel: Profile,
    chip: Chip,
    byrate: [i8; 44],
    offset: [i8; 5],
    limits: [[i8; 8]; 2],
    ru: [[i8; 3]; 2],
    /// phy.h `rtw89_txpwr_limit_ax` page bytes 8..40 per ntx (mcs_20m[1..4],
    /// mcs_40m, mcs_80m, mcs_160m, mcs_40m_0p5/2p5); zero at 20MHz.
    extra: [[i8; 32]; 2],
    /// `rtw89_txpwr_limit_ru_ax` ru26/52/106 sections 1..4 per ntx (`[ntx][sec-1][ru]`).
    ru_extra: [[[i8; 3]; 3]; 2],
    shape: [u8; 2],
}
/// Linux `rtw89_phy_read_txpwr_limit` source: firmware TXPWR_LMT/LMT_RU
/// elements (replacing the static table) or the frozen rtw8852b_table.c rows
/// (B) / the transcribed rtw8852a_table.c rows (A).
struct Source<'a> {
    limit: Option<&'a [u8]>,
    ru: Option<&'a [u8]>,
    ghz5: bool,
    chip: Chip,
}
impl Source<'_> {
    /// `[ntx][bf]` limit of (bw, rs, ch) at WW, `rtw89_channel_to_idx(ch)`.
    fn limit(&self, bw: Width, rs: u8, ch: u8) -> Result<[[i8; 2]; 2], Error> {
        let index = super::operating_channel::channel_to_idx(ch);
        if let Some(bytes) = self.limit {
            let mut out = [[0; 2]; 2];
            for e in entries(bytes, 7, 7)? {
                if e[0] == bw as u8 && e[2] == rs && e[4] == 0 && e[5] == index {
                    out[e[1] as usize][e[3] as usize] = e[6] as i8;
                }
            }
            return Ok(out);
        }
        if self.chip == Chip::A {
            // phy.c `rtw89_phy_read_txpwr_limit` at regd WW, no DAG/SAR/TPE:
            // the A static tables carry the limit directly for every
            // (bw, rs) the fill asks about, so there is no per-channel
            // flattening and no separate 40/80MHz row table. A supports
            // 20/40/80MHz only (`rtw8852a_chip_info.support_bandwidths`).
            let bw = match bw {
                Width::Mhz20 => 0,
                Width::Mhz40 => 1,
                Width::Mhz80 => 2,
                Width::Mhz160 => return Err(Error::Policy),
            };
            return Ok(core::array::from_fn(|ntx| {
                core::array::from_fn(|bf| {
                    tables_a::lmt(self.ghz5, bw, ntx as u8, rs, bf as u8, tables_a::WW, index)
                })
            }));
        }
        let pick = |row: &[[i8; 8]; 2], base: usize| {
            core::array::from_fn(|n| [row[n][base], row[n][base + 1]])
        };
        let sparse = |rows: &[(u8, [[i8; 2]; 2])]| {
            rows.iter()
                .find(|(center, _)| *center == ch)
                .map_or([[0; 2]; 2], |(_, row)| *row)
        };
        Ok(match (bw, rs) {
            (Width::Mhz20, 0..=2) => {
                let row = self.channel20(ch)?.limits;
                pick(&row, [0, 4, 6][usize::from(rs)])
            }
            (Width::Mhz40, 0) if !self.ghz5 => pick(&self.channel20(ch)?.limits, 2),
            (Width::Mhz40, 2) if self.ghz5 => sparse(&channels::MCS40_5GHZ),
            (Width::Mhz40, 2) => sparse(&channels::MCS40_2GHZ),
            (Width::Mhz80, 2) if self.ghz5 => sparse(&channels::MCS80_5GHZ),
            _ => [[0; 2]; 2],
        })
    }
    /// `[ntx][ru26, ru52, ru106]` RU limits of the 20MHz channel `ch`.
    fn ru(&self, ch: u8) -> Result<[[i8; 3]; 2], Error> {
        let index = super::operating_channel::channel_to_idx(ch);
        if let Some(bytes) = self.ru {
            let mut out = [[0; 3]; 2];
            for e in entries(bytes, 5, 5)? {
                if e[0] < 3 && e[2] == 0 && e[3] == index {
                    out[e[1] as usize][e[0] as usize] = e[4] as i8;
                }
            }
            return Ok(out);
        }
        if self.chip == Chip::A {
            // phy.c `rtw89_phy_read_txpwr_limit_ru` at regd WW.
            return Ok(core::array::from_fn(|ntx| {
                core::array::from_fn(|ru| {
                    tables_a::lmt_ru(self.ghz5, ru as u8, ntx as u8, tables_a::WW, index)
                })
            }));
        }
        Ok(self.channel20(ch)?.ru)
    }
    fn channel20(&self, ch: u8) -> Result<channels::ChannelPower, Error> {
        if self.ghz5 {
            let slot = super::operating_channel::GHZ5
                .iter()
                .position(|&primary| primary == ch)
                .ok_or(Error::Policy)?;
            Ok(channels::CHANNELS_5GHZ[slot])
        } else if (1..=14).contains(&ch) {
            Ok(channels::CHANNELS[usize::from(ch - 1)])
        } else {
            Err(Error::Policy)
        }
    }
}
/// A 20MHz static row at regd WW in the B `ChannelPower` slot layout:
/// limits `[cck20, cck40, ofdm, mcs20]` x `[nonbf, bf]` per ntx, ru
/// `[ru26, ru52, ru106]` per ntx. Reads `rtw89_8852a_txpwr_lmt_{2,5}g` /
/// `_ru_{2,5}g` through [`tables_a`] at `rtw89_channel_to_idx(primary)`;
/// primaries the A table does not cover (5GHz 169/173/177) read 0, exactly
/// as Linux reads the unlisted cells.
fn channel20_a(channel: Profile) -> ([[i8; 8]; 2], [[i8; 3]; 2]) {
    let ghz5 = channel.is_5ghz();
    let idx = channel.power_index();
    let mut limits = [[0i8; 8]; 2];
    let mut ru = [[0i8; 3]; 2];
    for ntx in 0..2u8 {
        for bf in 0..2u8 {
            let row = &mut limits[usize::from(ntx)];
            row[usize::from(bf)] = tables_a::lmt(ghz5, 0, ntx, 0, bf, tables_a::WW, idx);
            row[2 + usize::from(bf)] = tables_a::lmt(ghz5, 1, ntx, 0, bf, tables_a::WW, idx);
            row[4 + usize::from(bf)] = tables_a::lmt(ghz5, 0, ntx, 1, bf, tables_a::WW, idx);
            row[6 + usize::from(bf)] = tables_a::lmt(ghz5, 0, ntx, 2, bf, tables_a::WW, idx);
        }
        for r in 0..3u8 {
            ru[usize::from(ntx)][usize::from(r)] =
                tables_a::lmt_ru(ghz5, r, ntx, tables_a::WW, idx);
        }
    }
    (limits, ru)
}
fn selected(elements: &[Element], id: u32, rfe: u8) -> Result<Option<&[u8]>, Error> {
    let mut out: Option<(u8, &[u8])> = None;
    for elm in elements.iter().filter(|e| e.id == id) {
        let h = elm.bytes.get(..8).ok_or(Error::Table)?;
        let n = u32::from_le_bytes(h[4..8].try_into().unwrap()) as usize;
        let size = usize::from(h[3]);
        if h[..2] != [0, 0]
            || size == 0
            || n == 0
            || n.checked_mul(size).and_then(|v| v.checked_add(8)) != Some(elm.bytes.len())
        {
            return Err(Error::Table);
        }
        if h[2] == rfe || (h[2] == 0 && out.is_none_or(|(old, _)| old == 0)) {
            out = Some((h[2], &elm.bytes));
        }
    }
    Ok(out.map(|(_, b)| b))
}
fn entries(
    bytes: &[u8],
    known: usize,
    minimum: usize,
) -> Result<impl Iterator<Item = [u8; 16]> + '_, Error> {
    let size = usize::from(bytes[3]);
    if size < minimum || size > 255 || known > 16 {
        return Err(Error::Table);
    }
    for e in bytes[8..].chunks_exact(size) {
        if e.get(known..)
            .is_some_and(|ext| ext.iter().any(|&v| v != 0))
        {
            return Err(Error::Table);
        }
    }
    Ok(bytes[8..].chunks_exact(size).map(move |e| {
        let mut x = [0; 16];
        let n = e.len().min(known);
        x[..n].copy_from_slice(&e[..n]);
        x
    }))
}
impl Plan {
    pub(super) fn channel(&self) -> Profile {
        self.channel
    }
    /// Which chip's static tables back this plan.
    pub(super) fn chip(&self) -> Chip {
        self.chip
    }
    #[cfg(any(test, feature = "kernel-test"))]
    pub(in crate::rtw89) fn fixture_defaults() -> Result<Self, Error> {
        Self::from_elements(&[], 1)
    }
    #[cfg(any(test, feature = "kernel-test"))]
    pub(in crate::rtw89) fn fixture_defaults_for_channel(channel: Profile) -> Result<Self, Error> {
        Self::from_elements_for_channel(&[], 1, channel, Chip::B)
    }
    #[cfg(any(test, feature = "kernel-test"))]
    pub(in crate::rtw89) fn fixture_defaults_a() -> Result<Self, Error> {
        Self::from_elements_a(&[], 1)
    }
    #[cfg(any(test, feature = "kernel-test"))]
    pub(in crate::rtw89) fn fixture_defaults_a_for_channel(
        channel: Profile,
    ) -> Result<Self, Error> {
        Self::from_elements_a_for_channel(&[], 1, channel)
    }
    #[cfg(any(test, feature = "kernel-test"))]
    pub(in crate::rtw89) fn limits_and_ru(&self) -> ([[i8; 8]; 2], [[i8; 3]; 2]) {
        (self.limits, self.ru)
    }

    pub fn from_assets(assets: &Assets, rfe: u8) -> Result<Self, Error> {
        Self::from_elements(assets.elements(), rfe)
    }
    pub(super) fn from_assets_for_channel(
        assets: &Assets,
        rfe: u8,
        channel: Profile,
    ) -> Result<Self, Error> {
        Self::from_elements_for_channel(assets.elements(), rfe, channel, Chip::B)
    }
    /// RTL8852A plan from the container's firmware TXPWR elements over the
    /// static `rtw8852a_table.c` tables (`tables_a`). The A radio owner
    /// wires this in; the shape step is absent by construction (Linux
    /// `rtw8852a_set_txpwr` has none).
    pub fn from_assets_a(assets: &Assets, rfe: u8) -> Result<Self, Error> {
        Self::from_elements_a(assets.elements(), rfe)
    }
    pub(super) fn from_assets_a_for_channel(
        assets: &Assets,
        rfe: u8,
        channel: Profile,
    ) -> Result<Self, Error> {
        Self::from_elements_a_for_channel(assets.elements(), rfe, channel)
    }
    fn from_elements(elements: &[Element], rfe: u8) -> Result<Self, Error> {
        Self::from_elements_for_channel(elements, rfe, Profile::INITIAL, Chip::B)
    }
    fn from_elements_a(elements: &[Element], rfe: u8) -> Result<Self, Error> {
        Self::from_elements_a_for_channel(elements, rfe, Profile::INITIAL)
    }
    fn from_elements_a_for_channel(
        elements: &[Element],
        rfe: u8,
        channel: Profile,
    ) -> Result<Self, Error> {
        Self::from_elements_for_channel(elements, rfe, channel, Chip::A)
    }
    fn from_elements_for_channel(
        elements: &[Element],
        rfe: u8,
        channel: Profile,
        chip: Chip,
    ) -> Result<Self, Error> {
        if rfe == 255 {
            return Err(Error::Policy);
        }
        let mut plan = defaults::DEFAULT;
        plan.channel = channel;
        plan.chip = chip;
        let band = channel.band_index();
        let index = channel.power_index();
        if chip == Chip::A {
            // phy.c `rtw89_phy_load_txpwr_byrate` over
            // `rtw89_8852a_dflt_parms.byr_tbl`, then the WW 20MHz row of
            // `rtw89_8852a_txpwr_lmt_{2,5}g` / `_ru_{2,5}g` in the B
            // `ChannelPower` slot layout (cck20, cck40, ofdm, mcs20 per
            // [nonbf, bf]; ru26/52/106 per ntx).
            let (byrate, offset) = tables_a::byrate(band);
            plan.byrate = byrate;
            plan.offset = offset;
            let (limits, ru) = channel20_a(channel);
            plan.limits = limits;
            plan.ru = ru;
        } else {
            let captured = if channel.is_5ghz() {
                // rtw8852b_table.c `rtw89_8852b_txpwr_byrate` band 1 has no CCK row.
                plan.byrate[..4].fill(0);
                let slot = super::operating_channel::GHZ5
                    .iter()
                    .position(|&primary| primary == channel.primary())
                    .ok_or(Error::Policy)?;
                channels::CHANNELS_5GHZ[slot]
            } else {
                channels::CHANNELS[usize::from(index)]
            };
            plan.limits = captured.limits;
            plan.ru = captured.ru;
        }
        // Firmware element ids: TXPWR_LMT_{2,5}GHZ = 10/11, LMT_RU_{2,5}GHZ = 13/14.
        let (limit_id, ru_id, channels) = if channel.is_5ghz() {
            (11, 14, 53)
        } else {
            (10, 13, 14)
        };
        if let Some(bytes) = selected(elements, 9, rfe)? {
            plan.byrate = [0; 44];
            plan.offset = [0; 5];
            for e in entries(bytes, 11, 9)? {
                let (entry, nss, rs, start, len, bw, ofdma) = (
                    e[0],
                    e[1],
                    e[2],
                    usize::from(e[3]),
                    usize::from(e[4]),
                    e[9],
                    e[10],
                );
                let bound = match rs {
                    0 => 4,
                    1 => 8,
                    2 => 16,
                    3 => 4,
                    4 => 8,
                    _ => return Err(Error::Table),
                };
                if entry >= 3
                    || bw >= 5
                    || start + len > bound
                    || ((rs == 2 || rs == 3)
                        && (nss >= (if rs == 3 { 2 } else { 4 }) || ofdma >= 2))
                {
                    return Err(Error::Table);
                }
                if entry != band || bw != 0 || ((rs == 2 || rs == 3) && ofdma != 0) {
                    continue;
                }
                let base = match (rs, nss) {
                    (0, _) => Some((0, 4)),
                    (1, _) => Some((4, 8)),
                    (2, 0) => Some((12, 12)),
                    (2, 1) => Some((28, 12)),
                    (3, 0) => Some((24, 4)),
                    (3, 1) => Some((40, 4)),
                    (4, _) => None,
                    _ => continue,
                };
                for i in 0..len {
                    let v = if i < 4 { e[5 + i] as i8 } else { 0 };
                    if let Some((base, used)) = base {
                        if start + i < used {
                            plan.byrate[base + start + i] = v;
                        }
                    } else if start + i < 5 {
                        plan.offset[start + i] = v;
                    }
                }
            }
        }
        if let Some(bytes) = selected(elements, limit_id, rfe)? {
            plan.limits = [[0; 8]; 2];
            let widths = if channel.is_5ghz() { 4 } else { 2 };
            for e in entries(bytes, 7, 7)? {
                if e[0] >= widths
                    || e[1] >= 2
                    || e[2] >= 3
                    || e[3] >= 2
                    || e[4] >= 16
                    || e[5] >= channels
                {
                    return Err(Error::Table);
                }
                if e[4] != 0 || e[5] != index {
                    continue;
                }
                let base = match (e[0], e[2]) {
                    (0, 0) => 0,
                    (1, 0) => 2,
                    (0, 1) => 4,
                    (0, 2) => 6,
                    _ => continue,
                };
                plan.limits[e[1] as usize][base + e[3] as usize] = e[6] as i8;
            }
        }
        if let Some(bytes) = selected(elements, ru_id, rfe)? {
            plan.ru = [[0; 3]; 2];
            for e in entries(bytes, 5, 5)? {
                if e[0] >= 8 || e[1] >= 2 || e[2] >= 16 || e[3] >= channels {
                    return Err(Error::Table);
                }
                if e[0] < 3 && e[2] == 0 && e[3] == index {
                    plan.ru[e[1] as usize][e[0] as usize] = e[4] as i8;
                }
            }
        }
        if channel.width() != Width::Mhz20 {
            let source = Source {
                limit: selected(elements, limit_id, rfe)?,
                ru: selected(elements, ru_id, rfe)?,
                ghz5: channel.is_5ghz(),
                chip,
            };
            plan.fill_wide(&source)?;
        }
        // TX_SHAPE_LMT is B-only: `rtw8852a_set_txpwr` has no tx-shape
        // step, so an A plan never consumes element 16 and keeps shape
        // [0, 0] (its `visit` emits no shape writes).
        if chip == Chip::B {
            if let Some(bytes) = selected(elements, 16, rfe)? {
                plan.shape = [0; 2];
                for e in entries(bytes, 5, 4)? {
                    if e[0] >= 8 || e[1] >= 2 || e[2] >= 16 || e[4] >= 3 {
                        return Err(Error::Table);
                    }
                    if e[0] == band && e[2] == 0 && e[4] == 0 {
                        plan.shape[e[1] as usize] = e[3];
                    }
                }
            }
        }
        Ok(plan)
    }
    /// phy.c `rtw89_phy_fill_txpwr_limit_{40m,80m}_ax` and
    /// `rtw89_phy_fill_txpwr_limit_ru_{40m,80m}_ax` for `chan->channel` (center)
    /// and `chan->primary_channel`; every other page field stays zero
    /// (`memset`), including CCK on 5GHz and at 80MHz.
    fn fill_wide(&mut self, source: &Source<'_>) -> Result<(), Error> {
        let (ch, pri) = (self.channel.center(), self.channel.primary());
        let mut page = [[0i8; 40]; 2];
        let mut put = |offset: usize, row: [[i8; 2]; 2]| {
            for n in 0..2 {
                page[n][offset..offset + 2].copy_from_slice(&row[n]);
            }
        };
        // Page layout: cck_20m 0, cck_40m 2, ofdm 4, mcs_20m[i] 6+2i,
        // mcs_40m[i] 22+2i, mcs_80m[i] 30+2i, mcs_160m 34, 0p5 36, 2p5 38.
        put(4, source.limit(Width::Mhz20, 1, pri)?);
        let subchannels: alloc::vec::Vec<u8> = self.channel.subchannels().collect();
        for (i, &sub) in subchannels.iter().enumerate() {
            put(6 + 2 * i, source.limit(Width::Mhz20, 2, sub)?);
        }
        match self.channel.width() {
            // 160MHz: rtw8852b.c `support_bandwidths` has none.
            Width::Mhz20 | Width::Mhz160 => return Err(Error::Policy),
            Width::Mhz40 => {
                put(0, source.limit(Width::Mhz20, 0, ch - 2)?);
                put(2, source.limit(Width::Mhz40, 0, ch)?);
                put(22, source.limit(Width::Mhz40, 2, ch)?);
            }
            Width::Mhz80 => {
                let low = source.limit(Width::Mhz40, 2, ch - 4)?;
                let high = source.limit(Width::Mhz40, 2, ch + 4)?;
                put(22, low);
                put(24, high);
                put(30, source.limit(Width::Mhz80, 2, ch)?);
                put(
                    36,
                    core::array::from_fn(|n| {
                        core::array::from_fn(|bf| low[n][bf].min(high[n][bf]))
                    }),
                );
            }
        }
        for (n, page) in page.iter().enumerate() {
            self.limits[n].copy_from_slice(&page[..8]);
            self.extra[n].copy_from_slice(&page[8..]);
        }
        self.ru = [[0; 3]; 2];
        self.ru_extra = [[[0; 3]; 3]; 2];
        for (i, &sub) in subchannels.iter().enumerate() {
            let row = source.ru(sub)?;
            for (n, row) in row.into_iter().enumerate() {
                if i == 0 {
                    self.ru[n] = row;
                } else {
                    self.ru_extra[n][i - 1] = row;
                }
            }
        }
        Ok(())
    }
    /// Bind signed source units and the exact fixed power/response profile. These
    /// bytes make no physical power claim; measured conducted maxima are separate.
    pub fn bind(&self, hash: &mut narf_crypto::sha256::Sha256) {
        // The chip tag keeps an A plan distinct from a B plan with
        // identical bytes (e.g. 2.4GHz channel 1, where the A and B WW
        // rows agree): the binding is per chip program, not per byte row.
        if self.chip == Chip::A {
            // Channel identity is hashed directly (band/primary/center/
            // width): the B `Profile::bind` carries B TSSI/SCO/FIR geometry
            // the A program does not assert.
            let identity = [
                self.channel.band_index(),
                self.channel.primary(),
                self.channel.center(),
                self.channel.width() as u8,
            ];
            if self.channel.width() != Width::Mhz20 {
                hash.update(b"A WW0 native wide40/80 source RF2 MAC1 BB3;equal A/B ref0;actual center/subchannel CCK/OFDM/MCS20/40/80/0p5 and RU sections;no inferred dBm/SAR/antenna offset curves");
                hash.update(&identity);
                for n in 0..2 {
                    for &v in self.extra[n]
                        .iter()
                        .chain(self.ru_extra[n].iter().flatten())
                    {
                        hash.update(&v.to_le_bytes());
                    }
                }
            } else if self.channel == Profile::INITIAL {
                hash.update(b"A WW0 ch1 20 source RF2 MAC1 BB3;equal A/B ref0;CCK+OFDM autoresponse;no SAR/antenna offset curves");
            } else if self.channel.is_5ghz() {
                hash.update(b"A WW0 native5GHz20 source RF2 MAC1 BB3;equal A/B ref0;actual perchannel OFDM/MCS/RU limits, no CCK;no inferred dBm/SAR/antenna offset curves");
                hash.update(&identity);
            } else {
                hash.update(b"A WW0 native noninitial2.4GHz20 source RF2 MAC1 BB3;equal A/B ref0;actual perchannel CCK/OFDM/MCS/RU limits;no inferred dBm/SAR/antenna offset curves");
                hash.update(&identity);
            }
        } else if self.channel.width() != Width::Mhz20 {
            hash.update(b"B WW0 native wide40/80 source RF2 MAC1 BB3;equal A/B ref0;actual center/subchannel CCK/OFDM/MCS20/40/80/0p5 and RU sections;no inferred dBm/SAR/antenna offset curves");
            self.channel.bind(hash);
            for n in 0..2 {
                for &v in self.extra[n]
                    .iter()
                    .chain(self.ru_extra[n].iter().flatten())
                {
                    hash.update(&v.to_le_bytes());
                }
            }
        } else if self.channel == Profile::INITIAL {
            hash.update(b"B WW0 ch1 20 source RF2 MAC1 BB3;equal A/B ref0;CCK+OFDM autoresponse;no SAR/antenna offset curves");
        } else if self.channel.is_5ghz() {
            hash.update(b"B WW0 native5GHz20 source RF2 MAC1 BB3;equal A/B ref0;actual perchannel OFDM/MCS/RU limits, no CCK;OFDM shape only;no inferred dBm/SAR/antenna offset curves");
            self.channel.bind(hash);
        } else {
            hash.update(b"B WW0 native noninitial2.4GHz20 source RF2 MAC1 BB3;equal A/B ref0;actual perchannel CCK/OFDM/MCS/RU limits;no inferred dBm/SAR/antenna offset curves");
            self.channel.bind(hash);
        }
        for row in [
            &self.byrate[..],
            &self.offset[..],
            &self.limits[0][..],
            &self.limits[1][..],
            &self.ru[0][..],
            &self.ru[1][..],
        ] {
            for &v in row {
                hash.update(&v.to_le_bytes());
            }
        }
        hash.update(&self.shape);
    }
    fn visit(&self, mut emit: impl FnMut(u32, u32, u32) -> Result<(), Error>) -> Result<(), Error> {
        for (i, bytes) in self.byrate.chunks_exact(4).enumerate() {
            let mut v = [0; 4];
            for (k, b) in bytes.iter().enumerate() {
                v[k] = (*b >> 1) as u8;
            }
            emit(0xd2c0 + i as u32 * 4, u32::MAX, u32::from_le_bytes(v))?;
        }
        let mut offset = 0;
        for (i, v) in self.offset.iter().enumerate() {
            offset |= ((i32::from(*v >> 1) as u32) & 15) << (4 * i);
        }
        emit(0xd204, 0xfffff, offset)?;
        // `rtw8852bx_set_tx_shape`: the CCK DFIR is 2.4GHz only, and only
        // on B: `rtw8852a_set_txpwr` has no tx-shape step, so an A plan
        // never writes the CCK DFIR or the 0x14494 shape word.
        if self.chip == Chip::B {
            if !self.channel.is_5ghz() {
                let fir = self.channel.cck_fir(self.shape[0]);
                for (i, v) in fir.into_iter().enumerate() {
                    emit(0x10000 + 0x2300 + i as u32 * 4, u32::MAX, v)?;
                }
            }
            emit(0x14494, 0x3000000, u32::from(self.shape[1]))?;
        }
        for p in 0..2 {
            let mut page = [0u8; 40];
            for (i, v) in self.limits[p].iter().chain(&self.extra[p]).enumerate() {
                page[i] = (*v >> 1) as u8;
            }
            for (i, b) in page.chunks_exact(4).enumerate() {
                emit(
                    0xd2ec + p as u32 * 40 + i as u32 * 4,
                    u32::MAX,
                    u32::from_le_bytes(b.try_into().unwrap()),
                )?;
            }
        }
        for p in 0..2 {
            let mut page = [0u8; 24];
            for (i, v) in self.ru[p].iter().enumerate() {
                page[i * 8] = (*v >> 1) as u8;
            }
            for (section, row) in self.ru_extra[p].iter().enumerate() {
                for (i, v) in row.iter().enumerate() {
                    page[i * 8 + section + 1] = (*v >> 1) as u8;
                }
            }
            for (i, b) in page.chunks_exact(4).enumerate() {
                emit(
                    0xd33c + p as u32 * 24 + i as u32 * 4,
                    u32::MAX,
                    u32::from_le_bytes(b.try_into().unwrap()),
                )?;
            }
        }
        reference(emit)
    }
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum State {
    #[default]
    New,
    Preparing,
    Configured,
}
#[derive(Default)]
pub(super) struct Power {
    state: State,
}
pub(super) fn reference(
    mut emit: impl FnMut(u32, u32, u32) -> Result<(), Error>,
) -> Result<(), Error> {
    emit(0xd200, 0xffffc00, 0)?;
    for a in [0x15804, 0x17804, 0x15808, 0x17808] {
        emit(a, 0x7ffffff, (172 << 18) | (312 << 9))?;
    }
    Ok(())
}
fn apply(io: &mut impl Interface, a: u32, m: u32, v: u32) -> Result<(), Error> {
    io.admit()?;
    let expected = if m == u32::MAX {
        v
    } else {
        let old = io.read32(a)?;
        if old == u32::MAX {
            return Err(super::power::Error::Gone.into());
        }
        (old & !m) | ((v << m.trailing_zeros()) & m)
    };
    io.admit()?;
    io.write32(a, expected)?;
    io.admit()?;
    let actual = io.read32(a)?;
    if actual == u32::MAX || actual & m != expected & m {
        return Err(super::power::Error::Access.into());
    }
    Ok(())
}
/// # Safety
/// Same exclusive current measured B/A preparation as Power::prepare; only the
/// source initial reference-control prefix, no emission authorization.
pub(super) unsafe fn initial_reference(io: &mut impl Interface) -> Result<(), Error> {
    reference(|a, m, v| apply(io, a, m, v))
}
impl Power {
    pub fn state(&self) -> State {
        self.state
    }
    /// # Safety
    /// Exclusive actual B/A/PHY0 awake initial owner, CMAC TX/ordinary DMA closed,
    /// current signed full recipe and measured all-path response envelope. This
    /// writes only source controls; caller owns actual RFK and terminal cleanup.
    pub unsafe fn prepare(&mut self, io: &mut impl Interface, plan: &Plan) -> Result<(), Error> {
        if self.state != State::New {
            return Err(Error::Terminal);
        }
        self.state = State::Preparing;
        plan.visit(|a, m, v| apply(io, a, m, v))?;
        self.state = State::Configured;
        Ok(())
    }
}

#[cfg(any(test, feature = "kernel-test"))]
#[path = "radio_power/tests.rs"]
mod tests;
