// SPDX-License-Identifier: GPL-2.0-only OR BSD-3-Clause
// SPDX-FileCopyrightText: NARF contributors

// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.
//! Station channel-switch following (B11): the mac80211 side (spectmgmt.c
//! `ieee80211_parse_ch_switch_ie`, mlme.c `ieee80211_sta_process_chanswitch`,
//! `ieee80211_csa_switch_work`, `ieee80211_chswitch_post_beacon`,
//! `ieee80211_sta_abort_chanswitch`) and the iwlwifi firmware-timed switch
//! (mvm/mac-ctxt.c `iwl_mvm_channel_switch_start_notif` /
//! `iwl_mvm_channel_switch_error_notif`, mld/notif.c
//! `iwl_mld_handle_channel_switch_start_notif` /
//! `iwl_mld_handle_channel_switch_error_notif`).
//!
//! Every claimed firmware advertises `CHANNEL_SWITCH_ERROR_NOTIF`, so mvm
//! takes its "new flow" (the firmware times the switch from the AP's
//! beacons): no `CHANNEL_SWITCH_TIME_EVENT_CMD`, no CSA session protection
//! and no beacon-filter disable; `channel_switch_rx_beacon` and
//! `abort_channel_switch` return early. The firmware's
//! `CHANNEL_SWITCH_START_NOTIF` is `ieee80211_chswitch_done(success)`.
//! 2.4/5 GHz only; the driver owner refuses 6 GHz, MLO and P2P-client
//! switches before this state machine sees them.

/// fw/api/mac-cfg.h MAC_CONF_GROUP ids.
pub(super) const START_NOTIF: (u8, u8) = (3, 0xff);
pub(super) const ERROR_NOTIF: (u8, u8) = (3, 0xf9);
pub(super) const CANCEL_CMD: (u8, u8) = (3, 6);

/// fw/api/mac-cfg.h `CS_ERR_*`.
const CS_ERR_COUNT_ERROR: u32 = 1 << 0;
const CS_ERR_LONG_DELAY_AFTER_CS: u32 = 1 << 1;
const CS_ERR_TX_BLOCK_TIMER_EXPIRED: u32 = 1 << 3;

/// 5 GHz 80/160 MHz centres whose 20 MHz subchannels are all real NVM
/// channels (cfg80211 `cfg80211_chandef_valid` + the channel list).
const CENTERS_80: [u8; 9] = [42, 58, 74, 90, 106, 122, 138, 155, 171];
const CENTERS_160: [u8; 4] = [50, 82, 114, 163];

/// A 2.4/5 GHz channel definition in the iwlwifi width encoding the
/// station's PHY/TLC use (20=0, 40=1, 80=2, 160=3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Chandef {
    pub primary: u8,
    pub width: u8,
    pub center: u8,
}

fn two_ghz(channel: u8) -> bool {
    (1..=14).contains(&channel)
}

fn known(channel: u8) -> bool {
    super::station_api::channel_index(channel).is_some()
}

impl Chandef {
    pub(super) fn twenty(primary: u8) -> Option<Self> {
        known(primary).then_some(Self {
            primary,
            width: 0,
            center: primary,
        })
    }
    /// HT40 with the secondary channel above (offset 1) or below (3).
    pub(super) fn forty(primary: u8, offset: u8) -> Option<Self> {
        let secondary = match offset {
            1 => primary.checked_add(4)?,
            3 => primary.checked_sub(4)?,
            _ => return None,
        };
        Self::with_secondary(primary, secondary)
    }
    fn with_secondary(primary: u8, secondary: u8) -> Option<Self> {
        if !known(primary) || !known(secondary) || two_ghz(primary) != two_ghz(secondary) {
            return None;
        }
        if primary.abs_diff(secondary) != 4 || secondary == 14 || primary == 14 {
            return None;
        }
        let lower = primary.min(secondary);
        // 5 GHz HT40 pairs: 36/40 .. 140/144, then 149/153 .. 173/177.
        if !(two_ghz(primary)
            || lower <= 140 && (lower - 36) % 8 == 0
            || lower >= 149 && (lower - 149) % 8 == 0)
        {
            return None;
        }
        Some(Self {
            primary,
            width: 1,
            center: ((u16::from(primary) + u16::from(secondary)) / 2) as u8,
        })
    }
    pub(super) fn eighty(primary: u8, center: u8) -> Option<Self> {
        (CENTERS_80.contains(&center)
            && [2, 6].contains(&primary.abs_diff(center))
            && known(primary))
        .then_some(Self {
            primary,
            width: 2,
            center,
        })
    }
    pub(super) fn one_sixty(primary: u8, center: u8) -> Option<Self> {
        (CENTERS_160.contains(&center)
            && [2, 6, 10, 14].contains(&primary.abs_diff(center))
            && known(primary))
        .then_some(Self {
            primary,
            width: 3,
            center,
        })
    }
    /// The primary channel's 40 MHz half (for 80 MHz and wider).
    fn primary40(self) -> Option<Self> {
        let offset = if self.width == 2 {
            // Primary in the lower or upper 40 of the 80.
            if self.primary < self.center {
                self.center - 4
            } else {
                self.center + 4
            }
        } else {
            return None;
        };
        let secondary = (2 * u16::from(offset)).checked_sub(u16::from(self.primary))?;
        Self::with_secondary(self.primary, u8::try_from(secondary).ok()?)
    }
    /// mac80211 `ieee80211_chandef_downgrade`: 160 to its primary 80, 80 to
    /// its primary 40, 40 to the primary 20.
    pub(super) fn downgrade(self) -> Self {
        let narrower = match self.width {
            3 => {
                let center = if self.primary < self.center {
                    self.center - 8
                } else {
                    self.center + 8
                };
                Self::eighty(self.primary, center)
            }
            2 => self.primary40(),
            _ => None,
        };
        narrower.unwrap_or(Self {
            primary: self.primary,
            width: 0,
            center: self.primary,
        })
    }
    /// Downgraded until no wider than `limit`.
    pub(super) fn limited(mut self, limit: u8) -> Self {
        while self.width > limit {
            self = self.downgrade();
        }
        self
    }
    /// cfg80211 `cfg80211_chandef_compatible`: the narrower is the wider's
    /// own primary part.
    pub(super) fn compatible(self, other: Self) -> bool {
        self.limited(other.width) == other.limited(self.width)
    }
    /// cfg80211 `NL80211_CHAN_WIDTH_*` and centre frequency for nl80211.
    pub(super) fn nl80211(self) -> (u32, u32, u32) {
        // ieee80211_channel_to_frequency in the primary's band: a 40/80/160
        // centre (38, 42, 50, ...) is no 20 MHz channel of its own.
        let mhz = |channel: u8| match (two_ghz(self.primary), channel) {
            (true, 14) => 2484,
            (true, channel) => 2407 + 5 * u32::from(channel),
            (false, channel) => 5000 + 5 * u32::from(channel),
        };
        let width = match self.width {
            // NL80211_CHAN_WIDTH_20 / 40 / 80 / 160.
            0 => 1,
            1 => 2,
            2 => 3,
            _ => 5,
        };
        (mhz(self.primary), width, mhz(self.center))
    }
}

/// A Channel Switch Announcement (37) or Extended CSA (60) with the width
/// elements that accompany it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Announcement {
    pub mode: u8,
    pub channel: u8,
    pub count: u8,
    pub operating_class: Option<u8>,
    pub secondary_offset: Option<u8>,
    /// Wide Bandwidth Channel Switch (194): width, CCFS0, CCFS1.
    pub wide: Option<[u8; 3]>,
}

fn wide_in_wrapper(mut subelements: &[u8]) -> Option<[u8; 3]> {
    while let [id, len, tail @ ..] = subelements {
        let body = tail.get(..usize::from(*len))?;
        if *id == 194 {
            return body.get(..3)?.try_into().ok();
        }
        subelements = &tail[body.len()..];
    }
    None
}

/// cfg80211 `ieee80211_operating_class_to_band` (2.4/5 GHz classes).
fn class_band_two(class: u8) -> Option<bool> {
    match class {
        81..=84 => Some(true),
        112 | 115..=130 => Some(false),
        _ => None,
    }
}

/// The CSA/ECSA in `ies` (`ext` is a public-action ECSA body that
/// mac80211 treats as the element). An ECSA whose operating class names a
/// band wins over the CSA (`ieee80211_parse_ch_switch_ie`). `None`: no
/// switch this owner understands.
pub(super) fn announcement(ies: &[u8], ext: Option<[u8; 4]>) -> Option<Announcement> {
    let (mut csa, mut ecsa, mut offset, mut wide) = (None, ext, None, None);
    let mut rest = ies;
    while let [id, len, tail @ ..] = rest {
        let Some(body) = tail.get(..usize::from(*len)) else {
            break;
        };
        match (*id, body) {
            (37, &[mode, channel, count]) if csa.is_none() => csa = Some((mode, channel, count)),
            (60, &[mode, class, channel, count]) if ecsa.is_none() => {
                ecsa = Some([mode, class, channel, count])
            }
            (62, &[value]) if offset.is_none() => offset = Some(value),
            (194, &[a, b, c, ..]) if wide.is_none() => wide = Some([a, b, c]),
            (196, wrapper) if wide.is_none() => wide = wide_in_wrapper(wrapper),
            _ => {}
        }
        rest = &tail[body.len()..];
    }
    let (mode, class, channel, count) = match ecsa {
        Some([mode, class, channel, count]) if class_band_two(class).is_some() => {
            (mode, Some(class), channel, count)
        }
        _ => {
            let (mode, channel, count) = csa?;
            (mode, None, channel, count)
        }
    };
    Some(Announcement {
        mode,
        channel,
        count,
        operating_class: class,
        secondary_offset: offset,
        wide,
    })
}

/// cfg80211 `ieee80211_operating_class_to_chandef` (2.4/5 GHz).
fn class_chandef(class: u8, primary: u8) -> Option<Chandef> {
    match class {
        81 | 82 | 115 | 118 | 121 | 124 | 125 => Chandef::twenty(primary),
        83 | 116 | 119 | 122 | 126 => Chandef::forty(primary, 1),
        84 | 117 | 120 | 123 | 127 => Chandef::forty(primary, 3),
        128 => CENTERS_80
            .iter()
            .find_map(|&center| Chandef::eighty(primary, center)),
        129 => CENTERS_160
            .iter()
            .find_map(|&center| Chandef::one_sixty(primary, center)),
        _ => None,
    }
}

/// mac80211 `wbcs_elem_to_chandef` (no 80+80 owner: its primary 80).
pub(super) fn wide_chandef(primary: u8, [width, ccfs0, ccfs1]: [u8; 3]) -> Option<Chandef> {
    match width {
        1 if ccfs1 != 0 && ccfs0.abs_diff(ccfs1) == 8 => Chandef::one_sixty(primary, ccfs1),
        1 | 3 => Chandef::eighty(primary, ccfs0),
        2 => Chandef::one_sixty(primary, ccfs0),
        _ => Chandef::with_secondary(
            primary,
            u8::try_from((2 * u16::from(ccfs0)).checked_sub(u16::from(primary))?).ok()?,
        ),
    }
}

/// The connection mode (`conn->mode`) the parser filters with.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Mode {
    Legacy,
    Ht,
    Vht,
}

/// The parsed switch (`struct ieee80211_csa_ie`): the AP's chandef and the
/// one this station uses there (no wider than `limit`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Target {
    pub ap: Chandef,
    pub oper: Chandef,
    pub block_tx: bool,
    pub count: u8,
}

/// `ieee80211_parse_ch_switch_ie` for an association on `two_ghz` band in
/// `mode` with bandwidth `limit`: `Ok(None)` is "nothing understood" (1),
/// `Err` the invalid/inconsistent case (-EINVAL).
pub(super) fn parse(
    ann: Option<Announcement>,
    two_ghz_band: bool,
    mode: Mode,
    limit: u8,
) -> Result<Option<Target>, &'static str> {
    let Some(ann) = ann else {
        return Ok(None);
    };
    let band = ann
        .operating_class
        .and_then(class_band_two)
        .unwrap_or(two_ghz_band);
    let primary = ann.channel;
    if !known(primary) || two_ghz(primary) != band || band && primary > 14 {
        return Err("BSS switches to an unsupported channel");
    }
    let (offset, wide) = if mode < Mode::Ht || limit < 1 {
        (None, None)
    } else {
        (ann.secondary_offset, ann.wide.filter(|_| mode >= Mode::Vht))
    };
    let oper = match offset {
        Some(offset @ (1 | 3)) => {
            Chandef::forty(primary, offset).ok_or("BSS switches to an invalid HT40 channel")?
        }
        _ => Chandef::twenty(primary).ok_or("BSS switches to an unsupported channel")?,
    };
    let block_tx = ann.mode == 1;
    let count = ann.count;
    let ap = wide
        .and_then(|wide| wide_chandef(primary, wide))
        .or_else(|| ann.operating_class.and_then(|c| class_chandef(c, primary)));
    let Some(ap) = ap.filter(|_| mode >= Mode::Ht && limit >= 1) else {
        return Ok(Some(Target {
            ap: oper,
            oper,
            block_tx,
            count,
        }));
    };
    // validate_chandef_by_ht_vht_oper: an HT connection reads it as HT.
    let ap = if mode >= Mode::Vht && !band {
        ap
    } else {
        ap.limited(1)
    };
    let used = ap.limited(limit);
    if !used.compatible(oper) {
        return Err("CSA has inconsistent channel data");
    }
    Ok(Some(Target {
        ap,
        oper: used,
        block_tx,
        count,
    }))
}

/// Where the elements came from (`enum ieee80211_csa_source`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Source {
    Beacon,
    /// The link's per-STA profile in another link's beacon
    /// (`ieee80211_mgd_check_cross_link_csa`).
    OtherLink,
    ProtectedAction,
    UnprotectedAction,
}

/// What the owner must do for one processed frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Event {
    None,
    /// drv_pre_channel_switch + chanctx reservation + started notify.
    Start(Target),
    /// `ieee80211_chswitch_post_beacon` (first beacon on the new channel).
    PostBeacon,
    /// `ieee80211_sta_abort_chanswitch`.
    Abort,
    /// An inactive link's CSA is no longer in its per-STA profile:
    /// `ieee80211_sta_other_link_csa_disappeared` checks the RNR.
    Disappeared,
    /// csa_connection_drop_work (no deauth when TX was blocked).
    Disconnect(&'static str),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    /// Announced; waiting for the firmware's switch start.
    Announced,
    /// The firmware started the switch; the owner reprograms the channel.
    Switching,
    /// `csa.waiting_bcn`: the channel moved; the first beacon finishes.
    WaitingBeacon,
}

/// One station link's CSA state (`link->conf->csa_active`,
/// `u.mgd.csa.{waiting_bcn,blocked_tx,ignored_same_chan}`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub(super) struct Station {
    active: Option<(Target, Phase)>,
    /// TX blocked by a quiet CSA (a public action without protection
    /// blocks too, until a beacon decides).
    pub blocked_tx: bool,
    ignored_same_chan: bool,
}

impl Station {
    pub(super) fn active(&self) -> bool {
        self.active.is_some()
    }
    pub(super) fn target(&self) -> Option<Target> {
        self.active.map(|(target, _)| target)
    }
    pub(super) fn switching(&self) -> bool {
        matches!(self.active, Some((_, Phase::Switching)))
    }
    pub(super) fn waiting_beacon(&self) -> bool {
        matches!(self.active, Some((_, Phase::WaitingBeacon)))
    }

    /// `ieee80211_sta_process_chanswitch` for the association link (always
    /// active, with the driver's `channel_switch` op and CHANCTX_STA_CSA).
    /// `parsed` is [`parse`]'s verdict; `current` the link's chandef;
    /// `usable` the regulatory check of the target (`cfg80211_chandef_usable`).
    pub(super) fn process(
        &mut self,
        source: Source,
        parsed: Result<Option<Target>, &'static str>,
        current: Chandef,
        usable: impl FnOnce(Chandef) -> bool,
    ) -> Event {
        self.process_link(source, parsed, current, usable, true)
    }

    /// [`Self::process`] for one link of an MLD association, `link_active`
    /// as `ieee80211_vif_link_active`. An announcement learned from another
    /// link's beacon (`Source::OtherLink`) only starts a switch: an active
    /// link then waits for its own beacon, an inactive link completes when
    /// its switch time passes (the caller's software switch) or reports
    /// `Disappeared` when the profile no longer carries it.
    pub(super) fn process_link(
        &mut self,
        source: Source,
        parsed: Result<Option<Target>, &'static str>,
        current: Chandef,
        usable: impl FnOnce(Chandef) -> bool,
        link_active: bool,
    ) -> Event {
        let parsed = match parsed {
            Err(_) if source == Source::UnprotectedAction => return Event::None,
            Err(reason) => return self.drop_connection(None, reason),
            Ok(parsed) => parsed,
        };
        let mut posted = false;
        if let Some((_, phase)) = self.active {
            match source {
                Source::ProtectedAction | Source::UnprotectedAction => return Event::None,
                Source::Beacon if phase == Phase::WaitingBeacon => {
                    self.post_beacon();
                    // A CSA still present is a new CSA (possibly to self).
                    posted = true;
                }
                Source::Beacon if parsed.is_none() => {
                    self.abort();
                    return Event::Abort;
                }
                // drv_channel_switch_rx_beacon: the new flow returns early.
                Source::Beacon => return Event::None,
                // An active link waits for its own beacon.
                Source::OtherLink if link_active => return Event::None,
                Source::OtherLink if phase == Phase::WaitingBeacon => {
                    self.post_beacon();
                    posted = true;
                }
                // Still announced: already known.
                Source::OtherLink if parsed.is_some() => return Event::None,
                Source::OtherLink => return Event::Disappeared,
            }
        }
        let done = if posted {
            Event::PostBeacon
        } else {
            Event::None
        };
        let Some(target) = parsed else {
            self.blocked_tx = false;
            return done;
        };
        if source == Source::UnprotectedAction {
            if target.block_tx {
                self.blocked_tx = true;
            }
            return done;
        }
        if posted {
            // Report the finished switch first; the next beacon starts the
            // new one (mac80211 would process it in the same call).
            return done;
        }
        if two_ghz(target.oper.primary) != two_ghz(current.primary) {
            return self.drop_connection(Some(target), "AP switches to a different band");
        }
        if !usable(target.oper) {
            return self.drop_connection(Some(target), "AP switches to an unusable channel");
        }
        if target.oper == current && (!target.block_tx || source != Source::Beacon) {
            self.ignored_same_chan = true;
            return Event::None;
        }
        self.active = Some((target, Phase::Announced));
        self.ignored_same_chan = false;
        self.blocked_tx = target.block_tx;
        Event::Start(target)
    }

    fn drop_connection(&mut self, target: Option<Target>, reason: &'static str) -> Event {
        // csa_active + blocked_tx so the drop sends no deauthentication
        // while TX is forbidden.
        if let Some(target) = target {
            self.active = Some((target, Phase::Announced));
            self.blocked_tx = target.block_tx;
        }
        Event::Disconnect(reason)
    }

    /// `ieee80211_chswitch_post_beacon` state reset.
    fn post_beacon(&mut self) {
        self.active = None;
        self.blocked_tx = false;
    }

    /// `ieee80211_sta_abort_chanswitch`.
    fn abort(&mut self) {
        self.active = None;
        self.blocked_tx = false;
    }

    /// `CHANNEL_SWITCH_START_NOTIF` for this link: `true` starts the switch
    /// (`ieee80211_chswitch_done(true)`); `false` means no CSA is known and
    /// the firmware's switch must be cancelled (`CANCEL_CHANNEL_SWITCH_CMD`).
    pub(super) fn firmware_started(&mut self) -> bool {
        match self.active.as_mut() {
            Some((_, phase @ Phase::Announced)) => {
                *phase = Phase::Switching;
                true
            }
            // Already switching or switched: nothing new to do.
            Some(_) => true,
            None => false,
        }
    }

    /// The channel was reprogrammed (`ieee80211_csa_switch_work`).
    pub(super) fn switched(&mut self) {
        if let Some((_, phase)) = self.active.as_mut() {
            *phase = Phase::WaitingBeacon;
        }
    }

    /// Association ended, or an inactive link's software switch completed
    /// (`ieee80211_csa_switch_work` for an inactive link clears
    /// `csa_active`).
    pub(super) fn reset(&mut self) {
        *self = Self::default();
    }

    /// `ieee80211_sta_abort_chanswitch` after the RNR shows the switch was
    /// called off.
    pub(super) fn abort_switch(&mut self) {
        self.abort();
    }
}

/// mlme.c `link->u.mgd.csa.time`: `(max(count, 1) - 1) * beacon_int` TU
/// after the announcement, in milliseconds.
pub(super) fn switch_delay_ms(count: u8, beacon_interval_tu: u16) -> u64 {
    let tu = u64::from(count.max(1) - 1) * u64::from(beacon_interval_tu);
    tu * 1024 / 1000
}

/// cfg80211 `ieee80211_operating_class_to_band`: 0 = 2.4 GHz, 1 = 5 GHz,
/// 2 = 6 GHz.
fn class_band(class: u8) -> Option<u8> {
    match class {
        81..=84 => Some(0),
        112 | 115..=130 => Some(1),
        131..=137 => Some(2),
        _ => None,
    }
}

/// mlme.c `ieee80211_sta_csa_rnr_iter` over the Reduced Neighbor Report
/// elements of `ies`: the (band, channel) cfg80211 `cfg80211_iter_rnr`
/// finds for `link_id` of AP MLD `mld_id` in a TBTT-type entry of at least
/// `ieee80211_tbtt_info_ge_11` (16 octets). `None` when no entry names
/// the link or its operating class has no band (both disconnect).
pub(super) fn rnr_link_channel(ies: &[u8], mld_id: u8, link_id: u8) -> Option<(u8, u8)> {
    let mut rest = ies;
    while let [id, len, tail @ ..] = rest {
        let body = tail.get(..usize::from(*len))?;
        rest = &tail[body.len()..];
        if *id != 201 {
            continue;
        }
        let mut pos = body;
        while pos.len() >= 4 {
            let (header, len) = (pos[0], usize::from(pos[1]));
            let count = usize::from(header >> 4) + 1;
            let Some(entries) = pos.get(4..4 + count * len) else {
                break;
            };
            if header & 3 == 0 && len >= 16 {
                for info in entries.chunks_exact(len) {
                    let params = u16::from_le_bytes([info[14], info[15]]);
                    if info[13] == mld_id && (params & 0xf) as u8 == link_id {
                        return class_band(pos[2]).map(|band| (band, pos[3]));
                    }
                }
            }
            pos = &pos[4 + count * len..];
        }
    }
    None
}

/// `CHANNEL_SWITCH_START_NOTIF` id: v1 `id_and_color` (mac id in the low
/// byte, `FW_CTXT_ID_MSK`), v3 `link_id`.
pub(super) fn start_notif_id(payload: &[u8], version: u8) -> Option<u32> {
    let id = u32::from_le_bytes(payload.get(..4)?.try_into().ok()?);
    Some(if version < 3 { id & 0xff } else { id })
}

/// `CHANNEL_SWITCH_ERROR_NOTIF` (v1 mac id / v2 link id, then the error
/// mask): `Some(id)` when the error disconnects
/// (`ieee80211_channel_switch_disconnect`).
pub(super) fn error_disconnects(payload: &[u8]) -> Option<u32> {
    if payload.len() < 8 {
        return None;
    }
    let id = u32::from_le_bytes(payload[..4].try_into().ok()?);
    let mask = u32::from_le_bytes(payload[4..8].try_into().ok()?);
    (mask & (CS_ERR_COUNT_ERROR | CS_ERR_LONG_DELAY_AFTER_CS | CS_ERR_TX_BLOCK_TIMER_EXPIRED) != 0)
        .then_some(id)
}

/// `struct iwl_cancel_channel_switch_cmd`.
pub(super) fn cancel_command(id: u32) -> [u8; 4] {
    id.to_le_bytes()
}

/// A CSA action frame body (after the 24-byte header, decrypted):
/// spectrum management Channel Switch (category 0, action 4) and the
/// public/protected-dual Extended Channel Switch Announcement (category 4
/// or 9, action 4). `protected` is whether the frame was protected.
pub(super) fn action(body: &[u8], protected: bool) -> Option<(Source, Option<Announcement>)> {
    match body {
        [0, 4, ies @ ..] => Some((Source::ProtectedAction, announcement(ies, None))),
        [category @ (4 | 9), 4, mode, class, channel, count, ies @ ..] => {
            let source = if *category == 9 {
                if !protected {
                    return None;
                }
                Source::ProtectedAction
            } else {
                Source::UnprotectedAction
            };
            Some((
                source,
                announcement(ies, Some([*mode, *class, *channel, *count])),
            ))
        }
        _ => None,
    }
}

/// The AP's operation elements re-encoded for `target` (primary, HT
/// secondary offset/STA width, VHT width/CCFS) so the native PHY owner can
/// derive the post-switch PHY with its ordinary beacon parser. Other
/// elements are kept, the CSA ones dropped.
pub(super) fn retarget_operation(ies: &[u8], target: Chandef) -> alloc::vec::Vec<u8> {
    let mut out = alloc::vec::Vec::with_capacity(ies.len());
    let mut rest = ies;
    while let [id, len, tail @ ..] = rest {
        let Some(body) = tail.get(..usize::from(*len)) else {
            break;
        };
        rest = &tail[body.len()..];
        match *id {
            37 | 60 | 62 | 194 | 196 => continue,
            61 if body.len() >= 2 => {
                let mut op = body.to_vec();
                op[0] = target.primary;
                let offset = match target.width {
                    0 => 0,
                    _ if target.width == 1 && target.center > target.primary => 1,
                    1 => 3,
                    // 80/160: the primary's 40 MHz half.
                    _ => {
                        let forty = target.limited(1);
                        if forty.center > forty.primary {
                            1
                        } else {
                            3
                        }
                    }
                };
                op[1] = (op[1] & !7) | offset | if target.width >= 1 { 4 } else { 0 };
                out.extend_from_slice(&[61, *len]);
                out.extend_from_slice(&op);
                continue;
            }
            192 if body.len() >= 3 => {
                let mut op = body.to_vec();
                match target.width {
                    0 | 1 => op[..3].copy_from_slice(&[0, 0, 0]),
                    2 => op[..3].copy_from_slice(&[1, target.center, 0]),
                    _ => {
                        let eighty = target.limited(2);
                        op[..3].copy_from_slice(&[1, eighty.center, target.center]);
                    }
                }
                out.extend_from_slice(&[192, *len]);
                out.extend_from_slice(&op);
                continue;
            }
            _ => {}
        }
        out.extend_from_slice(&[*id, *len]);
        out.extend_from_slice(body);
    }
    out
}

#[cfg(any(test, feature = "kernel-test"))]
#[path = "csa_tests.rs"]
mod tests;
