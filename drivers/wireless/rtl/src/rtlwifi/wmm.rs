// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/realtek/rtlwifi/. See LICENSES.md.

//! RTL8188EE source rtl_get_hal_edca_param/rtl88ee HW_VAR_ACM_CTRL.
use super::{firmware_transport::Io, prepare::Error};
use narf_wireless::wmm::Parameters;
pub(super) fn admit(p: Parameters, short: bool) -> Result<[u32; 4], Error> {
    admit_profile(p, short, false)
}
fn admit_profile(p: Parameters, short: bool, ht: bool) -> Result<[u32; 4], Error> {
    if p.ac[0].admission_control
        || p.ac.iter().any(|a| {
            a.ecw_min == 0
                || a.ecw_min > 15
                || a.ecw_max > 15
                || a.ecw_min > a.ecw_max
                || a.aifsn < 2
                || a.aifsn > 15
                || a.txop > 0x7ff
        })
    {
        return Err(Error::Packet);
    }
    let mut words = [0; 4];
    for (index, a) in p.ac.iter().enumerate() {
        let min = if index == 0 {
            a.ecw_min.max(5)
        } else {
            a.ecw_min
        };
        let max = if index == 0 {
            a.ecw_max.max(10)
        } else {
            a.ecw_max
        };
        let aifsn = if index == 0 { a.aifsn.max(3) } else { a.aifsn };
        // base.c::rtl_get_hal_edca_param(N_24G) uses16/9 even though
        // the chip's separate HW_VAR_SIFS response registers use14us.
        let aifs = u32::from(aifsn) * if ht || short { 9 } else { 20 } + if ht { 16 } else { 10 };
        if aifs > 255 {
            return Err(Error::Packet);
        }
        let txop = if index == 0 { 0 } else { a.txop };
        words[index] = u32::from(txop) << 16 | u32::from(max) << 12 | u32::from(min) << 8 | aifs;
    }
    Ok(words)
}
pub(super) fn program(io: &impl Io, p: Parameters, short: bool) -> Result<(), Error> {
    program_profile(io, p, short, false)
}
pub(super) fn program_ht(io: &impl Io, p: Parameters) -> Result<(), Error> {
    program_profile(io, p, true, true)
}
fn program_profile(io: &impl Io, p: Parameters, short: bool, ht: bool) -> Result<(), Error> {
    let words = admit_profile(p, short, ht)?; // Reject every row before the first write.
    for (reg, value) in [0x508, 0x50c, 0x504, 0x500].into_iter().zip(words) {
        io.write32(reg, value)?;
        if io.read32(reg)? != value {
            return Err(Error::Readback);
        }
    }
    let acm = io.read8(0x5c0)? & !0x0e;
    io.write8(0x5c0, acm)?;
    if io.read8(0x5c0)? != acm {
        return Err(Error::Readback);
    }
    Ok(())
}
/// Host 802.1D priority (TID) for one Ethernet frame on a WMM station.
///
/// `cfg80211_classify8021d(skb, NULL)` derives the user priority from the
/// IPv4/IPv6 DSCP (RFC 8325), MPLS TC or 802.21; mac80211's
/// `ieee80211_downgrade_queue` then walks VO->VI->BE->BK while the AP's
/// `wmm_acm` bitmap (`ieee80211_sta_wmm_params`) marks the AC as admission
/// controlled. NARF never holds a TSPEC, so no ACM AC is ever admitted;
/// BK is the terminal fallback exactly as in mac80211. BE ACM is already
/// refused by [`admit`] before association.
pub(crate) fn priority(ethernet: &[u8], p: &Parameters) -> u8 {
    let mut tid = narf_drivers_wireless_ath_core::eth::classify8021d(ethernet) & 7;
    // Parameters use canonical ACI order BE0, BK1, VI2, VO3.
    while p.ac[match tid {
        1 | 2 => 1,
        4 | 5 => 2,
        6 | 7 => 3,
        _ => 0,
    }]
    .admission_control
    {
        tid = match tid {
            6 | 7 => 5,
            4 | 5 => 3,
            0 | 3 => 2,
            _ => break,
        };
    }
    tid
}
