// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/ath/ath10k/. See LICENSES.md.

//! Linux ath10k wmi{,-tlv}.{c,h}; no ath11k command shapes are reused.
use super::{Error, Management, ScanEvent};
use crate::ath10k::wmi_boot::{Capabilities, Dialect};
use alloc::vec::Vec;

pub(crate) const MAX_SCAN_SSIDS: usize = 16;
pub(crate) const MAX_SCAN_IE_LEN: u16 = 256;

#[derive(Clone, Copy, Debug)]
pub(super) struct Wire {
    pub dialect: Dialect,
    pub scan: u32,
    pub stop_scan: u32,
    pub channels: u32,
    pub create: u32,
    pub scan_event: u32,
    pub management_event: u32,
}
impl Wire {
    /// `WMI_VDEV_SET_PARAM` RTS/CTS on the station `vdev`
    /// (`mac.c::ath10k_recalc_rtscts_prot`, `ath10k_bss_info_changed`).
    pub fn protection(
        self,
        vdev: u8,
        request: super::StationProtection,
    ) -> Result<[Vec<u8>; 3], Error> {
        let (id, cts, enable) = match self.dialect {
            Dialect::Main | Dialect::Tlv => (0x5008, 26, 44),
            Dialect::TenOne => (0x901a, 24, 43),
            Dialect::TenTwo | Dialect::TenTwoFour => (0x9019, 24, 43),
            Dialect::TenFour => (0x901c, 26, 45),
        };
        let make = |parameter, value| {
            let tlv = self.dialect == Dialect::Tlv;
            let mut out = packet(id, if tlv { 16 } else { 12 })?;
            let at = if tlv {
                header(&mut out, 95, 12);
                8
            } else {
                4
            };
            put(&mut out, at, u32::from(vdev));
            put(&mut out, at + 4, parameter);
            put(&mut out, at + 8, value);
            Ok::<_, Error>(out)
        };
        // WMI_RTSCTS_ENABLED1 + ACROSS_SW_RETRIES2<<4, then native
        // use_cts_prot boolean, then the actual threshold. No guessed ACK.
        Ok([
            make(enable, 0x21)?,
            make(cts, u32::from(request.cts_protection))?,
            make(1, request.rts_threshold.map_or(u32::MAX, u32::from))?,
        ])
    }
    fn ps_ids(self) -> (u32, u32) {
        // Linux wmi.h MAIN/10X/10.2/10.4 and wmi-tlv.h command enums.
        match self.dialect {
            Dialect::Main | Dialect::Tlv => (0x9001, 0x9002),
            Dialect::TenOne => (0x902f, 0x9030),
            Dialect::TenTwo | Dialect::TenTwoFour => (0x9030, 0x9031),
            Dialect::TenFour => (0x9039, 0x903a),
        }
    }
    /// `WMI_STA_POWERSAVE_MODE` of the station `vdev`.
    pub fn station_ps_mode(self, vdev: u8, enabled: bool) -> Result<Vec<u8>, Error> {
        let tlv = self.dialect == Dialect::Tlv;
        let mut out = packet(self.ps_ids().0, if tlv { 12 } else { 8 })?;
        let at = if tlv {
            header(&mut out, 108, 8);
            8
        } else {
            4
        };
        put(&mut out, at, u32::from(vdev));
        put(&mut out, at + 4, u32::from(enabled));
        Ok(out)
    }
    /// `WMI_STA_POWERSAVE_PARAM` of the station `vdev`.
    pub fn station_ps_parameter(
        self,
        vdev: u8,
        parameter: u32,
        value: u32,
    ) -> Result<Vec<u8>, Error> {
        if !matches!(
            (parameter, value),
            (0, 0) | (1, 1) | (2, 0) | (4, 0) | (3, 1..=1000)
        ) {
            return Err(Error::Unsupported);
        }
        let tlv = self.dialect == Dialect::Tlv;
        let mut out = packet(self.ps_ids().1, if tlv { 16 } else { 12 })?;
        let at = if tlv {
            header(&mut out, 109, 12);
            8
        } else {
            4
        };
        put(&mut out, at, u32::from(vdev));
        put(&mut out, at + 4, parameter);
        put(&mut out, at + 8, value);
        Ok(out)
    }
    pub fn new(dialect: Dialect) -> Self {
        let (scan, stop_scan, channels, create, scan_event, management_event) = match dialect {
            Dialect::Main | Dialect::Tlv => (0x3001, 0x3002, 0x3003, 0x5001, 0x3001, 0x7001),
            Dialect::TenOne => (0x9000, 0x9001, 0x9002, 0x9011, 0x9000, 0x900c),
            Dialect::TenTwo | Dialect::TenTwoFour => {
                (0x9000, 0x9001, 0x9002, 0x9010, 0x9000, 0x900b)
            }
            Dialect::TenFour => (0x9000, 0x9001, 0x9002, 0x9013, 0x9000, 0x900b),
        };
        Self {
            dialect,
            scan,
            stop_scan,
            channels,
            create,
            scan_event,
            management_event,
        }
    }
    /// The managed station vdev: vdev0, VDEV_TYPE_STA, subtype NONE.
    pub fn create(&self, mac: [u8; 6]) -> Result<Vec<u8>, Error> {
        super::p2p::Vdev::new(0, super::p2p::Role::Station).create(self, mac)
    }
    pub fn channels(&self, channels: &[u16]) -> Result<Vec<u8>, Error> {
        validate_channels(channels)?;
        let tlv = self.dialect == Dialect::Tlv;
        let mut out = packet(
            self.channels,
            if tlv {
                12 + 28 * channels.len()
            } else {
                4 + 24 * channels.len()
            },
        )?;
        let mut at = 4;
        if tlv {
            put(&mut out, at, (79 << 16) | 4);
            at += 4;
        }
        put(&mut out, at, channels.len() as u32);
        at += 4;
        if tlv {
            put(&mut out, at, (18 << 16) | (28 * channels.len()) as u32);
            at += 4;
        }
        for frequency in channels {
            if tlv {
                put(&mut out, at, (80 << 16) | 24);
                at += 4;
            }
            put(&mut out, at, u32::from(*frequency));
            put(&mut out, at + 4, u32::from(*frequency));
            // PASSIVE, zero TX power and no IBSS/HT/VHT permission. 11G/11A.
            put(&mut out, at + 12, 0x80 | u32::from(*frequency < 3000));
            at += 24;
        }
        Ok(out)
    }
    /// Qualified station inventory, distinct from receive-only discovery.
    /// Linux mac.c::ath10k_update_channel_list sets HT40_PLUS here (not
    /// VDEV_START): each row is a real20MHz primary with its supported side.
    /// Only the exact fully granted pair replaces the passive inventory;
    /// an associated scan retains these occupied home rows during dwell.
    /// A VHT profile adds `WMI_CHAN_FLAG_ALLOW_VHT` (Linux sets it on every
    /// enabled row); a granted 80 MHz receipt lists all four segment rows.
    pub fn station_ht40_channels(
        &self,
        permission: &crate::ath10k::regulatory::Permission,
        vht: bool,
    ) -> Result<Vec<u8>, Error> {
        let secondary = permission.secondary.ok_or(Error::Unsupported)?;
        let low = if permission.width80 {
            permission.center - 30
        } else {
            permission.frequency.min(secondary)
        };
        let mut segment = Vec::new();
        segment.try_reserve_exact(8).map_err(|_| Error::NoMemory)?;
        if permission.width80 {
            segment.extend_from_slice(&[low, low + 20, low + 40, low + 60]);
            if let Some(center2) = permission.center2 {
                segment.extend_from_slice(&[
                    center2 - 30,
                    center2 - 10,
                    center2 + 10,
                    center2 + 30,
                ]);
            }
        } else {
            segment.extend_from_slice(&[permission.frequency, secondary]);
        }
        let mut out = self.channels(&segment)?;
        let tlv = self.dialect == Dialect::Tlv;
        for (i, frequency) in segment.iter().copied().enumerate() {
            let pair_base = permission
                .center2
                .filter(|center| frequency.abs_diff(*center) <= 30)
                .map_or(low, |center| center - 30);
            let at = if tlv { 20 + i * 28 } else { 8 + i * 24 };
            // Legacy11A inventory row, ALLOW_HT; only the lower channel of
            // each HT40 pair admits a positive secondary. No IBSS. A host
            // radar row is PASSIVE | DFS (Linux mac.c
            // ath10k_update_channel_list: `passive |= chan_radar`).
            let radar =
                super::beacon_hints::bit(frequency).is_some_and(|b| permission.radar & b != 0);
            put(
                &mut out,
                at + 12,
                u32::from(frequency < 3000)
                    | if radar { (1 << 7) | (1 << 10) } else { 0 }
                    | (1 << 11)
                    | if vht { 1 << 12 } else { 0 }
                    | if (frequency - pair_base) % 40 == 0 {
                        1 << 6
                    } else {
                        0
                    },
            );

            out[at + 17] = permission.half_dbm;
            out[at + 18] = permission.half_dbm;
            out[at + 21] = permission.half_dbm;
        }
        Ok(out)
    }
    pub fn scan(&self, sequence: u16, channels: &[u16]) -> Result<Vec<u8>, Error> {
        self.scan_mode(sequence, channels, &[], &[])
    }
    pub fn active_scan(
        &self,
        sequence: u16,
        channels: &[u16],
        ssids: &[Vec<u8>],
        extra_ies: &[u8],
    ) -> Result<Vec<u8>, Error> {
        validate_ssids(ssids)?;
        validate_probe_ies(extra_ies)?;
        self.scan_mode(sequence, channels, ssids, extra_ies)
    }
    /// `mac.c::ath10k_hw_scan` on the P2P_DEVICE vif: the scan is bound to
    /// that vdev (`arg->vdev_id = arvif->vdev_id`), so firmware sources its
    /// Probe Requests from the P2P Device Address. Probe content is the
    /// caller's (wpa_supplicant's P2P + WSC IEs and the `DIRECT-` SSID). A
    /// P2P probe never offers 11b rates (Wi-Fi P2P 2.4.1; mac80211 builds
    /// the P2P request with `no_cck` and an OFDM-only rate mask), so
    /// WMI_SCAN_ADD_CCK_RATES (0x4) is cleared from the active flags.
    /// TLV only (P2P exists only there).
    pub fn p2p_device_scan(
        &self,
        vdev: u8,
        sequence: u16,
        channels: &[u16],
        ssids: &[Vec<u8>],
        extra_ies: &[u8],
    ) -> Result<Vec<u8>, Error> {
        if self.dialect != Dialect::Tlv {
            return Err(Error::Unsupported);
        }
        let active = !ssids.is_empty();
        let mut out = if active {
            self.active_scan(sequence, channels, ssids, extra_ies)?
        } else if extra_ies.is_empty() {
            self.scan(sequence, channels)?
        } else {
            return Err(Error::Unsupported);
        };
        // `wmi_start_scan_common.vdev_id` follows scan_id and scan_req_id.
        put(&mut out, 16, u32::from(vdev));
        if active {
            // `scan_ctrl_flags`, the 15th common word.
            let flags = word(&out, 8 + 56)? & !0x4;
            put(&mut out, 8 + 56, flags);
        }
        Ok(out)
    }
    /// `mac.c::ath10k_hw_scan` on a station-type vif other than the managed
    /// one (the P2P client): `arg->vdev_id = arvif->vdev_id`, so firmware
    /// sources Probe Requests from that vif's address. Flags and probe
    /// content are the ordinary station scan's. TLV only.
    pub fn scan_on_vdev(
        &self,
        vdev: u8,
        sequence: u16,
        channels: &[u16],
        ssids: &[Vec<u8>],
        extra_ies: &[u8],
    ) -> Result<Vec<u8>, Error> {
        if self.dialect != Dialect::Tlv {
            return Err(Error::Unsupported);
        }
        let mut out = if !ssids.is_empty() {
            self.active_scan(sequence, channels, ssids, extra_ies)?
        } else if extra_ies.is_empty() {
            self.scan(sequence, channels)?
        } else {
            return Err(Error::Unsupported);
        };
        // `wmi_start_scan_common.vdev_id` follows scan_id and scan_req_id.
        put(&mut out, 16, u32::from(vdev));
        Ok(out)
    }
    pub fn active_channels(
        &self,
        permissions: &[crate::ath10k::regulatory::Permission],
    ) -> Result<Vec<u8>, Error> {
        let mut frequencies = Vec::new();
        frequencies
            .try_reserve_exact(permissions.len())
            .map_err(|_| Error::NoMemory)?;
        frequencies.extend(permissions.iter().map(|p| p.frequency));
        let mut out = self.channels(&frequencies)?;
        let tlv = self.dialect == Dialect::Tlv;
        let mut at = if tlv { 20 } else { 8 };
        for permission in permissions {
            // 11G, with no PASSIVE/IBSS/HT/VHT promotion. Power is half-dBm
            // in max/reg/max_tx fields (wmi_channel), not whole dBm.
            put(&mut out, at + 12, u32::from(permission.frequency < 3000));
            out[at + 17] = permission.half_dbm;
            out[at + 18] = permission.half_dbm;
            out[at + 21] = permission.half_dbm;
            at += if tlv { 28 } else { 24 };
        }
        Ok(out)
    }
    fn scan_mode(
        &self,
        sequence: u16,
        channels: &[u16],
        ssids: &[Vec<u8>],
        extra_ies: &[u8],
    ) -> Result<Vec<u8>, Error> {
        validate_channels(channels)?;
        if sequence == 0 || sequence > 4095 {
            return Err(Error::Exhausted);
        }
        let tlv = self.dialect == Dialect::Tlv;
        let main = matches!(self.dialect, Dialect::Main | Dialect::TenFour);
        let common = if tlv {
            100
        } else if main {
            64
        } else {
            60
        };
        let active = !ssids.is_empty();
        let padded_ies = extra_ies.len().div_ceil(4) * 4;
        let extra = 24
            + channels.len() * 4
            + ssids.len() * 36
            + usize::from(active && !tlv) * 8
            + padded_ies
            + usize::from(!extra_ies.is_empty() && !tlv) * 8;
        let mut out = packet(self.scan, common + extra + usize::from(tlv) * 4)?;
        let base = if tlv {
            header(&mut out, 77, 100);
            8
        } else {
            4
        };
        for (i, value) in [
            0xa000 | u32::from(sequence),
            0xa001,
            0,
            1,
            0x15f,
            50,
            150,
            50,
            500,
            0,
            0,
            0,
            20_000,
            5,
            // Keep passive wire compatibility. Active probes advertise CCK
            // and OFDM legacy rates, skip DFS, and retain probe-RX filtering.
            // TLV inverts FILTER_PROBE_REQ just as Linux wmi-tlv.c does.
            if active {
                if tlv {
                    0x5c
                } else {
                    0x7c
                }
            } else if tlv {
                0x11
            } else {
                0x31
            },
        ]
        .iter()
        .enumerate()
        {
            put(&mut out, base + i * 4, *value);
        }
        let mut at = base + common;
        if tlv {
            put(&mut out, base + 64, channels.len() as u32);
            put(&mut out, base + 68, 1); // num_bssids, preceding num_ssids.
            put(&mut out, base + 72, ssids.len() as u32);
            put(&mut out, base + 76, extra_ies.len() as u32);
            put(&mut out, base + 80, 3); // num_probes, unused by PASSIVE.
            put(&mut out, at, (16 << 16) | (4 * channels.len()) as u32);
            at += 4;
        } else {
            put(&mut out, at, 1);
            put(&mut out, at + 4, channels.len() as u32);
            at += 8;
        }
        for frequency in channels {
            put(&mut out, at, u32::from(*frequency));
            at += 4;
        }
        if tlv {
            put(&mut out, at, (19 << 16) | (36 * ssids.len()) as u32);
            at += 4;
        } else if active {
            put(&mut out, at, 2); // WMI_SSID_LIST_TAG
            put(&mut out, at + 4, ssids.len() as u32);
            at += 8;
        }
        for ssid in ssids {
            put(&mut out, at, ssid.len() as u32);
            out[at + 4..at + 4 + ssid.len()].copy_from_slice(ssid);
            at += 36;
        }
        if tlv {
            put(&mut out, at, (19 << 16) | 8);
            at += 4;
        } else {
            put(&mut out, at, 3);
            put(&mut out, at + 4, 1);
            at += 8;
        }
        out[at..at + 6].fill(0xff);
        at += 8;
        if tlv {
            put(&mut out, at, (17 << 16) | padded_ies as u32);
            at += 4;
        } else if !extra_ies.is_empty() {
            put(&mut out, at, 4); // WMI_IE_TAG (wmi.h).
            put(&mut out, at + 4, extra_ies.len() as u32);
            at += 8;
        }
        out[at..at + extra_ies.len()].copy_from_slice(extra_ies);
        at += padded_ies;
        if at != out.len() {
            return Err(Error::Malformed);
        }
        Ok(out)
    }
    pub fn roc(
        &self,
        vdev: u8,
        sequence: u16,
        frequency: u16,
        duration: u32,
    ) -> Result<Vec<u8>, Error> {
        if !(1..=super::offchannel::MAX_DURATION).contains(&duration) {
            return Err(Error::Unsupported);
        }
        let mut out = self.scan(sequence, &[frequency])?;
        let base = if self.dialect == Dialect::Tlv { 8 } else { 4 };
        // `wmi_start_scan_common.vdev_id` follows scan_id and scan_req_id.
        put(&mut out, base + 8, u32::from(vdev));
        // mac.c::ath10k_remain_on_channel fields, with a stricter native
        // finite dwell/max-scan budget. A delayed host/credit waiter cannot
        // extend RF beyond this requested interval. 10.x has no burst word.
        // PASSIVE/filter flags and empty probe content remain unchanged.
        for offset in [20, 24, 48] {
            put(&mut out, base + offset, duration);
        }
        if matches!(
            self.dialect,
            Dialect::Main | Dialect::TenFour | Dialect::Tlv
        ) {
            put(&mut out, base + 60, duration);
        }
        Ok(out)
    }
    pub fn stop_scan(&self, sequence: u16) -> Result<Vec<u8>, Error> {
        if sequence == 0 || sequence > 4095 {
            return Err(Error::Exhausted);
        }
        let tlv = self.dialect == Dialect::Tlv;
        let mut out = packet(self.stop_scan, 16 + usize::from(tlv) * 4)?;
        let at = if tlv {
            header(&mut out, 78, 16);
            8
        } else {
            4
        };
        put(&mut out, at, 0xa001);
        put(&mut out, at + 4, 0xa000 | u32::from(sequence));
        // Linux STOP_ONE serializes u.scan_id in the shared vdev_id union too.
        put(&mut out, at + 12, u32::from(sequence));
        Ok(out)
    }
    pub fn scan_event(&self, body: &[u8]) -> Result<ScanEvent, Error> {
        let body = if self.dialect == Dialect::Tlv {
            tag(body, 36)?
        } else {
            body
        };
        let event = ScanEvent {
            kind: word(body, 0)?,
            reason: word(body, 4)?,
            frequency: word(body, 8)?,
            request: word(body, 12)?,
            sequence: word(body, 16)?,
            vdev: word(body, 20)?,
        };
        if !event.kind.is_power_of_two() || event.kind & !0x1ff != 0 || event.reason > 4 {
            return Err(Error::Malformed);
        }
        Ok(event)
    }
    pub fn management(&self, body: &[u8], features: u64) -> Result<Management, Error> {
        let tlv = self.dialect == Dialect::Tlv;
        let (head, frame, offset) = if tlv {
            let head = tag(body, 44)?;
            if head.len() < 40 {
                return Err(Error::Malformed);
            }
            (head, tag(body, 17)?, 0)
        } else {
            let tenfour = self.dialect == Dialect::TenFour;
            let fixed = if tenfour {
                28
            } else if features & 1 != 0 {
                40
            } else {
                24
            };
            (
                body.get(..fixed).ok_or(Error::Malformed)?,
                body.get(fixed..).ok_or(Error::Malformed)?,
                if tenfour { 4 } else { 0 },
            )
        };
        let length = word(head, 16 + offset)? as usize;
        if length == 0 || length > 4096 {
            return Err(Error::Malformed);
        }
        let status = word(head, 20 + offset)?;
        let frame = frame.get(..length).ok_or(Error::Malformed)?;
        if !tlv && status & 0x40 != 0 {
            let extent = (length + 3) & !3;
            // EXT_INFO follows padded MPDU; validate before accessing/ignoring.
            body.get(head.len() + extent..head.len() + extent + 8)
                .ok_or(Error::Malformed)?;
        }
        Ok(Management {
            channel: word(head, 0)?,
            snr: word(head, 4)?,
            status,
            frame: owned(frame)?,
        })
    }
}

pub(super) fn validate_ssids(ssids: &[Vec<u8>]) -> Result<(), Error> {
    if ssids.is_empty() || ssids.len() > MAX_SCAN_SSIDS || ssids.iter().any(|s| s.len() > 32) {
        return Err(Error::Unsupported);
    }
    Ok(())
}
pub(super) fn packet(id: u32, body: usize) -> Result<Vec<u8>, Error> {
    let mut v = Vec::new();
    v.try_reserve_exact(4 + body).map_err(|_| Error::NoMemory)?;
    v.resize(4 + body, 0);
    put(&mut v, 0, id);
    Ok(v)
}
fn header(v: &mut [u8], tag: u16, len: u16) {
    put(v, 4, (u32::from(tag) << 16) | u32::from(len));
}
pub(super) fn put(v: &mut [u8], at: usize, value: u32) {
    v[at..at + 4].copy_from_slice(&value.to_le_bytes());
}
pub(super) fn word(v: &[u8], at: usize) -> Result<u32, Error> {
    Ok(u32::from_le_bytes(
        v.get(at..at + 4)
            .ok_or(Error::Malformed)?
            .try_into()
            .unwrap(),
    ))
}
pub(super) fn owned(v: &[u8]) -> Result<Vec<u8>, Error> {
    let mut out = Vec::new();
    out.try_reserve_exact(v.len())
        .map_err(|_| Error::NoMemory)?;
    out.extend_from_slice(v);
    Ok(out)
}
pub(super) fn tag(mut v: &[u8], wanted: u16) -> Result<&[u8], Error> {
    let mut found = None;
    while !v.is_empty() {
        let h = word(v, 0)?;
        let end = 4 + (h & 0xffff) as usize;
        let body = v.get(4..end).ok_or(Error::Malformed)?;
        if h >> 16 == u32::from(wanted) && found.replace(body).is_some() {
            return Err(Error::Malformed);
        }
        v = v.get(end..).ok_or(Error::Malformed)?;
    }
    found.ok_or(Error::Malformed)
}
pub(super) fn validate_channels(channels: &[u16]) -> Result<(), Error> {
    if channels.is_empty() || channels.len() > 64 {
        return Err(Error::Malformed);
    }
    for (i, f) in channels.iter().enumerate() {
        if frequency_to_channel(*f).is_none() || channels[..i].contains(f) {
            return Err(Error::Malformed);
        }
    }
    Ok(())
}
/// Linux wmi.h's WLAN_SCAN_PARAMS_MAX_IE_LEN is 256 for every dialect.
/// Firmware owns SSID and legacy rate generation. Other complete elements
/// remain opaque probe content and grant no station/PHY/policy authority.
pub(in crate::ath10k) fn validate_probe_ies(mut bytes: &[u8]) -> Result<(), Error> {
    if bytes.len() > usize::from(MAX_SCAN_IE_LEN) {
        return Err(Error::Unsupported);
    }
    while !bytes.is_empty() {
        let head = bytes.get(..2).ok_or(Error::Malformed)?;
        let end = 2 + usize::from(head[1]);
        let body = bytes.get(2..end).ok_or(Error::Malformed)?;
        match head[0] {
            0 | 1 | 50 => return Err(Error::Unsupported),
            221 if body.len() < 3 => return Err(Error::Malformed),
            255 if body.is_empty() => return Err(Error::Malformed),
            _ => {}
        }
        bytes = &bytes[end..];
    }
    Ok(())
}
pub(super) fn frequency_to_channel(f: u16) -> Option<u8> {
    if (2412..=2472).contains(&f) && (f - 2412) % 5 == 0 {
        return Some(((f - 2407) / 5) as u8);
    }
    if f == 2484 {
        return Some(14);
    }
    if f % 5 != 0 {
        return None;
    }
    let channel = (f.checked_sub(5000)?) / 5;
    (((36..=64).contains(&channel) || (100..=144).contains(&channel)) && channel % 4 == 0
        || matches!(channel, 149 | 153 | 157 | 161 | 165))
    .then_some(channel as u8)
}
pub(super) fn channel_to_frequency(c: u32) -> Option<u16> {
    let f = if c == 14 {
        2484
    } else if (1..=13).contains(&c) {
        2407 + c * 5
    } else if c <= 165 {
        5000 + c * 5
    } else {
        return None;
    };
    frequency_to_channel(f as u16).map(|_| f as u16)
}
pub(super) fn supported(caps: &Capabilities, frequency: u16) -> bool {
    let (low, high) = if frequency < 3000 {
        (caps.low_2ghz, caps.high_2ghz)
    } else {
        (caps.low_5ghz, caps.high_5ghz)
    };
    frequency_to_channel(frequency).is_some() && (low..=high).contains(&u32::from(frequency))
}

/// VDEV_START `band_center_freq2` and the extra channel flag, Linux wmi.c
/// `ath10k_wmi_put_wmi_channel`. `band_center_freq1` is always the primary80
/// half (`Permission::center`). VHT80_80 puts the other segment center;
/// VHT160 puts the whole 160 MHz center. Either sets
/// `WMI_CHAN_FLAG_DFS_CFREQ2` (1 << 15) when the 20 MHz channel just below
/// the other segment's center (`center2 - 10`) is a radar channel.
pub(super) fn start_center2(permission: &crate::ath10k::regulatory::Permission) -> (u32, u32) {
    let Some(center2) = permission.center2 else {
        return (0, 0);
    };
    let frequency = if permission.contiguous160() {
        (permission.center + center2) / 2
    } else {
        center2
    };
    let radar = super::beacon_hints::bit(center2 - 10).is_some_and(|b| permission.radar & b != 0);
    (u32::from(frequency), if radar { 1 << 15 } else { 0 })
}
#[cfg(any(test, feature = "kernel-test"))]
#[path = "tests.rs"]
mod tests;

#[path = "station_wire.rs"]
mod station;

#[path = "teardown_wire.rs"]
mod teardown;
