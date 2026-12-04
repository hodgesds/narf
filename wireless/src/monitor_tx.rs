// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Radiotap injection parsing: mac80211 tx.c `ieee80211_monitor_start_xmit`
//! (radiotap/802.11 extent checks) and `ieee80211_parse_tx_radiotap`, over a
//! port of net/wireless/radiotap.c's iterator without vendor namespaces
//! (mac80211 passes none). Parsing grants no transmit or RF authority; the
//! driver still applies its emission policy to the selected channel.
use super::Error;

const FLAGS: u32 = 1;
const RATE: u32 = 2;
const ANTENNA: u32 = 11;
const TX_FLAGS: u32 = 15;
const DATA_RETRIES: u32 = 17;
const MCS: u32 = 19;
const VHT: u32 = 21;
const RADIOTAP_NAMESPACE: u32 = 29;
const VENDOR_NAMESPACE: u32 = 30;
const EXT: u32 = 31;

/// `rtap_namespace_sizes`: (align, size) per radiotap-namespace field.
const SIZES: [(usize, usize); 22] = [
    (8, 8),  // TSFT
    (1, 1),  // FLAGS
    (1, 1),  // RATE
    (2, 4),  // CHANNEL
    (2, 2),  // FHSS
    (1, 1),  // DBM_ANTSIGNAL
    (1, 1),  // DBM_ANTNOISE
    (2, 2),  // LOCK_QUALITY
    (2, 2),  // TX_ATTENUATION
    (2, 2),  // DB_TX_ATTENUATION
    (1, 1),  // DBM_TX_POWER
    (1, 1),  // ANTENNA
    (1, 1),  // DB_ANTSIGNAL
    (1, 1),  // DB_ANTNOISE
    (2, 2),  // RX_FLAGS
    (2, 2),  // TX_FLAGS
    (1, 1),  // RTS_RETRIES
    (1, 1),  // DATA_RETRIES
    (0, 0),  // 18 is absent from Linux's table: align 0 ends parsing
    (1, 3),  // MCS
    (4, 8),  // AMPDU_STATUS
    (2, 12), // VHT
];

/// One radiotap-namespace argument: index and byte range in the header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Arg {
    index: u32,
    at: usize,
    size: usize,
}

/// `ieee80211_radiotap_iterator` with `vns == NULL`.
struct Iter<'a> {
    header: &'a [u8],
    arg_index: u32,
    shifter: u32,
    arg: usize,
    next_bitmap: usize,
    reset_on_ext: bool,
    /// `current_namespace`: Some(()) for radiotap, None inside an unknown
    /// vendor namespace.
    radiotap: bool,
    next_ns_data: usize,
}

impl<'a> Iter<'a> {
    /// `ieee80211_radiotap_iterator_init`.
    fn new(frame: &'a [u8]) -> Result<Self, Error> {
        if frame.len() < 8 || frame[0] != 0 {
            return Err(Error::Frame);
        }
        let length = usize::from(u16::from_le_bytes([frame[2], frame[3]]));
        if frame.len() < length {
            return Err(Error::Length);
        }
        let header = &frame[..length];
        let word = |at: usize| -> Option<u32> {
            Some(u32::from_le_bytes(header.get(at..at + 4)?.try_into().ok()?))
        };
        let shifter = u32::from_le_bytes(frame[4..8].try_into().unwrap());
        let mut arg = 8;
        if shifter & (1 << EXT) != 0 {
            if arg + 4 > length {
                return Err(Error::Length);
            }
            while word(arg).ok_or(Error::Length)? & (1 << EXT) != 0 {
                arg += 4;
                if arg + 4 > length {
                    return Err(Error::Length);
                }
            }
            arg += 4;
        }
        Ok(Self {
            header,
            arg_index: 0,
            shifter,
            arg,
            next_bitmap: 8,
            reset_on_ext: false,
            radiotap: true,
            next_ns_data: 0,
        })
    }

    /// `ieee80211_radiotap_iterator_next`: `Ok(None)` is -ENOENT.
    fn next(&mut self) -> Result<Option<Arg>, Error> {
        loop {
            let slot = self.arg_index % 32;
            if slot == EXT && self.shifter & 1 == 0 {
                return Ok(None);
            }
            let mut hit = false;
            if self.shifter & 1 != 0 {
                let (align, mut size) = match slot {
                    RADIOTAP_NAMESPACE | EXT => (1, 0),
                    VENDOR_NAMESPACE => (2, 6),
                    _ => match SIZES.get(self.arg_index as usize) {
                        Some(&(align, size)) if self.radiotap && align != 0 => (align, size),
                        _ if self.radiotap => return Ok(None),
                        _ => {
                            // An unknown vendor namespace: skip its data.
                            self.arg = self.next_ns_data;
                            self.shifter >>= 1;
                            self.arg_index += 1;
                            continue;
                        }
                    },
                };
                let pad = self.arg & (align - 1);
                if pad != 0 {
                    self.arg += align - pad;
                }
                if slot == VENDOR_NAMESPACE {
                    if self.arg + size > self.header.len() {
                        return Err(Error::Length);
                    }
                    let skip = usize::from(u16::from_le_bytes([
                        self.header[self.arg + 4],
                        self.header[self.arg + 5],
                    ]));
                    self.next_ns_data = self.arg + size + skip;
                    // find_ns with no vendor namespaces: always unknown.
                    size += skip;
                }
                let this = Arg {
                    index: self.arg_index,
                    at: self.arg,
                    size,
                };
                self.arg += size;
                if self.arg > self.header.len() {
                    return Err(Error::Length);
                }
                match slot {
                    VENDOR_NAMESPACE => {
                        self.reset_on_ext = true;
                        self.radiotap = false;
                        // mac80211 ignores the vendor namespace header.
                    }
                    RADIOTAP_NAMESPACE => {
                        self.reset_on_ext = true;
                        self.radiotap = true;
                    }
                    EXT => {
                        // `_next_bitmap` starts at it_optional (offset 8).
                        let at = self.next_bitmap;
                        self.shifter = u32::from_le_bytes(
                            self.header
                                .get(at..at + 4)
                                .ok_or(Error::Length)?
                                .try_into()
                                .unwrap(),
                        );
                        self.next_bitmap += 4;
                        if self.reset_on_ext {
                            self.arg_index = 0;
                        } else {
                            self.arg_index += 1;
                        }
                        self.reset_on_ext = false;
                        continue;
                    }
                    _ => hit = self.radiotap,
                }
                if hit {
                    self.shifter >>= 1;
                    self.arg_index += 1;
                    return Ok(Some(this));
                }
            }
            self.shifter >>= 1;
            self.arg_index += 1;
        }
    }
}

/// `ieee80211_hdrlen`.
pub fn hdrlen(fc: u16) -> usize {
    match (fc >> 2) & 3 {
        3 => 4,
        2 => {
            let mut length = if fc & 0x0300 == 0x0300 { 30 } else { 24 };
            if fc & 0x0080 != 0 {
                length += 2;
                if fc & 0x8000 != 0 {
                    length += 4;
                }
            }
            length
        }
        0 => 24 + if fc & 0x8000 != 0 { 4 } else { 0 },
        _ => {
            if fc & 0x00e0 == 0x00c0 {
                10
            } else {
                16
            }
        }
    }
}

/// An injected rate (`IEEE80211_TX_CTRL_RATE_INJECT`, `control.rates[0]`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TxRateKind {
    /// RATE in 500kbps units; the driver maps it onto its band's bitrates
    /// and drops the injected rate when none matches.
    Legacy(u8),
    /// HT MCS index.
    Ht(u8),
    /// VHT MCS and NSS (`ieee80211_rate_set_vht`).
    Vht { mcs: u8, nss: u8 },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TxRate {
    pub kind: TxRateKind,
    pub short_gi: bool,
    /// IEEE80211_TX_RC_{40,80,160}_MHZ_WIDTH, else 20.
    pub width_mhz: u32,
    /// DATA_RETRIES + 1, before the driver's `max_rate_tries` cap.
    pub count: u16,
}

/// What mac80211 derives from an injected radiotap frame before
/// `ieee80211_xmit`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TxInjection {
    /// `len_rthdr`: the MPDU starts here.
    pub header_len: usize,
    /// MPDU end after an `IEEE80211_RADIOTAP_F_FCS` trim.
    pub end: usize,
    /// `ieee80211_hdrlen` of the MPDU.
    pub mac_header_len: usize,
    /// IEEE80211_TX_INTFL_DONT_ENCRYPT (cleared by F_WEP).
    pub dont_encrypt: bool,
    /// IEEE80211_TX_CTL_DONTFRAG (cleared by F_FRAG).
    pub dont_fragment: bool,
    /// IEEE80211_TX_CTL_NO_ACK (TX_FLAGS F_TX_NOACK).
    pub no_ack: bool,
    /// IEEE80211_TX_CTRL_NO_SEQNO (F_TX_NOSEQNO).
    pub no_seqno: bool,
    /// IEEE80211_TX_CTRL_DONT_REORDER (F_TX_ORDER).
    pub dont_reorder: bool,
    /// `control.antennas` (2-bit bitmap).
    pub antennas: u8,
    /// IEEE80211_TX_CTL_LDPC and the TX_CTL_STBC stream count.
    pub ldpc: bool,
    pub stbc: u8,
    pub rate: Option<TxRate>,
}

impl TxInjection {
    pub fn mpdu<'a>(&self, frame: &'a [u8]) -> &'a [u8] {
        &frame[self.header_len..self.end]
    }
}

/// `ieee80211_monitor_start_xmit` + `ieee80211_parse_tx_radiotap` for a
/// frame on a channel `chandef_width_mhz` wide (`ieee80211_rate_bw_usable`).
pub fn parse_tx(frame: &[u8], chandef_width_mhz: u32) -> Result<TxInjection, Error> {
    let mut iter = Iter::new(frame)?;
    let header_len = iter.header.len();
    if frame.len() < header_len + 2 {
        return Err(Error::Frame);
    }
    let mac_header_len = hdrlen(u16::from_le_bytes([
        frame[header_len],
        frame[header_len + 1],
    ]));
    if frame.len() < header_len + mac_header_len {
        return Err(Error::Frame);
    }
    let mut out = TxInjection {
        header_len,
        end: frame.len(),
        mac_header_len,
        dont_encrypt: true,
        dont_fragment: true,
        no_ack: false,
        no_seqno: false,
        dont_reorder: false,
        antennas: 0,
        ldpc: false,
        stbc: 0,
        rate: None,
    };
    let mut rate = None;
    let mut short_gi = false;
    let mut width = 20;
    let mut retries = 0u8;
    while let Some(arg) = iter.next()? {
        let data = &iter.header[arg.at..arg.at + arg.size];
        match arg.index {
            FLAGS => {
                if data[0] & 0x10 != 0 {
                    // F_FCS: snip the FCS mac80211 recomputes.
                    if out.end < header_len + 4 {
                        return Err(Error::Length);
                    }
                    out.end -= 4;
                }
                if data[0] & 0x04 != 0 {
                    out.dont_encrypt = false;
                }
                if data[0] & 0x08 != 0 {
                    out.dont_fragment = false;
                }
            }
            TX_FLAGS => {
                let flags = u16::from_le_bytes([data[0], data[1]]);
                out.no_ack |= flags & 0x0008 != 0;
                out.no_seqno |= flags & 0x0010 != 0;
                out.dont_reorder |= flags & 0x0020 != 0;
            }
            RATE => {
                rate = Some(TxRateKind::Legacy(data[0]));
                short_gi = false;
                width = 20;
            }
            ANTENNA => {
                if data[0] < 2 {
                    out.antennas |= 1 << data[0];
                }
            }
            DATA_RETRIES => retries = data[0],
            MCS => {
                let (known, flags) = (data[0], data[1]);
                if known & 0x02 == 0 {
                    continue;
                }
                rate = Some(TxRateKind::Ht(data[2]));
                short_gi = known & 0x04 != 0 && flags & 0x04 != 0;
                width = if known & 0x01 != 0 && flags & 3 == 1 {
                    40
                } else {
                    20
                };
                if known & 0x10 != 0 && flags & 0x10 != 0 {
                    out.ldpc = true;
                }
                if known & 0x20 != 0 {
                    out.stbc |= (flags >> 5) & 3;
                }
            }
            VHT => {
                let known = u16::from_le_bytes([data[0], data[1]]);
                short_gi = known & 0x0004 != 0 && data[2] & 0x04 != 0;
                width = 20;
                if known & 0x0040 != 0 {
                    width = match data[3] {
                        1 => 40,
                        4 => 80,
                        11 => 160,
                        _ => 20,
                    };
                }
                let mut mcs = data[4] >> 4;
                if mcs > 11 {
                    mcs = 0;
                }
                let mut nss = data[4] & 0xf;
                if nss == 0 || nss > 8 {
                    nss = 1;
                }
                rate = Some(TxRateKind::Vht { mcs, nss });
            }
            _ => {}
        }
    }
    if let Some(kind) = rate {
        if width > 20 && width > chandef_width_mhz {
            return Err(Error::Frequency);
        }
        let chains = match kind {
            TxRateKind::Ht(32) => 1,
            TxRateKind::Ht(mcs) => 1 + u32::from(mcs >> 3),
            TxRateKind::Vht { nss, .. } => u32::from(nss),
            TxRateKind::Legacy(_) => 0,
        };
        if chains > out.antennas.count_ones() {
            out.antennas = 0;
        }
        out.rate = Some(TxRate {
            kind,
            short_gi,
            width_mhz: width,
            count: u16::from(retries) + 1,
        });
    }
    Ok(out)
}
