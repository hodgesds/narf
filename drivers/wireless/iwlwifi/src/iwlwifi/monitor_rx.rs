// SPDX-License-Identifier: GPL-2.0-only OR BSD-3-Clause
// SPDX-FileCopyrightText: NARF contributors

// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.
//! Monitor-mode receive metadata: one REPLY_RX_MPDU_CMD descriptor becomes
//! mac80211's `ieee80211_rx_status` and then a radiotap+MPDU capture.
//! Linux mvm/rxmq.c (`iwl_mvm_rx_mpdu_mq`, `iwl_mvm_rx_fill_status`,
//! `iwl_mvm_rx_he`, `iwl_mvm_decode_he_phy_data`, `iwl_mvm_decode_lsig`)
//! drives Gen2 and API89; mld/rx.c (`iwl_mld_rx_mpdu`,
//! `iwl_mld_rx_fill_status`, `iwl_mld_rx_he`, `iwl_mld_rx_eht`) drives
//! Bz/Sc. mvm's RX_NO_DATA_NOTIF (`iwl_mvm_rx_monitor_no_data`) becomes a
//! radiotap-only capture. Layouts: fw/api/rx.h, fw/api/rs.h. Decoding
//! grants no capture.
use alloc::vec::Vec;
use narf_wireless::monitor::{self, Ampdu, Encoding, RxStatus, Timestamp};

/// Which Linux op-mode's receive decoder this firmware is driven by.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Decoder {
    /// mvm/rxmq.c: descriptor PHY data (TSF_OVERLOAD) carries HE/L-SIG.
    Mvm,
    /// mld/rx.c without PHY_AIR_SNIFFER_NOTIF: rate_n_flags only.
    Mld,
}

/// Descriptor geometry: `iwl_rx_mpdu_desc` v1 (48 octets, pre-AX210) or
/// v3 (64 octets, AX210 and later).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Layout {
    /// The 22000 (API77) listener (mvm_monitor.rs).
    V1,
    V3,
}

const PHY_EOF_INDICATION: u16 = 1 << 0;
const PHY_AMPDU: u16 = 1 << 5;
const PHY_AMPDU_TOGGLE: u16 = 1 << 6;
const PHY_SHORT_PREAMBLE: u16 = 1 << 7;
const PHY_TSF_OVERLOAD: u16 = 1 << 8;
const PHY_DATA0_HE_DELIM_EOF: u32 = 1 << 31;

/// IEEE80211_RADIOTAP_TIMESTAMP_UNIT_US | _SPOS_PLCP_SIG_ACQ and the
/// 22us accuracy of mvm/mld `iwl_mac_hw_set_radiotap`.
const TIMESTAMP_UNITS_POS: u8 = 0x11;
const TIMESTAMP_ACCURACY: u16 = 22;

/// The retained per-capture decoder state (`mvm->ampdu_ref/ampdu_toggle`,
/// `mld->monitor.ampdu_ref/ampdu_toggle`).
#[derive(Debug)]
pub(super) struct Capture {
    decoder: Decoder,
    layout: Layout,
    /// `fw_rates_ver >= 3`: NSS at bit5 and a five-bit MCS.
    rates_v3: bool,
    /// IWL_UCODE_TLV_API_BAND_IN_RX_DATA (MLD always reports the band).
    band_in_rx: bool,
    ampdu_reference: u32,
    ampdu_toggle: bool,
    /// RX_NO_DATA_NOTIF notification version >= 3 (`iwl_rx_no_data_ver_3`).
    no_data_v3: bool,
}

/// `struct iwl_rx_no_data` (versions 1/2) and `_ver_3` (versions 3/4).
const NO_DATA_LEN: usize = 40;
const NO_DATA_V3_LEN: usize = 48;

/// The fields of one descriptor that monitor metadata consumes.
struct Phy {
    phy_info: u16,
    rate: u32,
    energy: (u8, u8),
    channel: u8,
    gp2: u32,
    tsf: u64,
    d0: u32,
    d1: u32,
    d2: u32,
    d3: u32,
    d4: u16,
    first_subframe: bool,
}

impl Capture {
    pub(super) fn new(
        decoder: Decoder,
        layout: Layout,
        rates_version: u8,
        band_in_rx: bool,
    ) -> Option<Self> {
        // NARF admits only rate formats v2/v3 (`sc_he::rates_version`);
        // the v1 conversion (`iwl_mvm_v3_rate_from_fw`) has no consumer.
        if !matches!(rates_version, 2 | 3) {
            return None;
        }
        Some(Self {
            decoder,
            layout,
            rates_v3: rates_version == 3,
            band_in_rx: band_in_rx || decoder == Decoder::Mld,
            ampdu_reference: 0,
            ampdu_toggle: false,
            no_data_v3: false,
        })
    }

    /// The firmware's RX_NO_DATA_NOTIF version (DATA_PATH_GROUP 0xf5;
    /// `iwl_fw_lookup_notif_ver(.., 0)`).
    pub(super) fn with_no_data_version(mut self, version: u8) -> Self {
        self.no_data_v3 = version >= 3;
        self
    }

    /// `iwl_mvm_rx_monitor_no_data` for one RX_NO_DATA_NOTIF from the
    /// default RX queue: a PPDU without an MPDU (NDP sounding, an unmatched
    /// HE-MU/TB PPDU, or a PHY error) as a radiotap-only capture with
    /// RX_FLAG_NO_PSDU. The PHY words are decoded as a TSF_OVERLOAD
    /// descriptor's, with the NSS taken from the RX vector. Linux MLD
    /// registers no such handler, so the MLD decoder refuses it.
    pub(super) fn no_data(&mut self, payload: &[u8]) -> Option<Vec<u8>> {
        if self.decoder != Decoder::Mvm || payload.len() < NO_DATA_LEN {
            return None;
        }
        let word = |at: usize| u32::from_le_bytes(payload[at..at + 4].try_into().unwrap());
        let (info, rssi) = (word(0), word(4));
        let rate = self.rate_v3(word(16));
        let format = (rate >> 8) & 7;
        // EHT needs the version-3 RX vectors (Linux drops it earlier);
        // NARF has no EHT no-data decoder (mvm drives no EHT part here).
        if self.no_data_v3 && payload.len() < NO_DATA_V3_LEN || format == 5 {
            return None;
        }
        let phy = Phy {
            phy_info: PHY_TSF_OVERLOAD,
            rate,
            energy: (rssi as u8, (rssi >> 8) as u8),
            channel: (rssi >> 16) as u8,
            gp2: word(8),
            tsf: 0,
            d0: word(20),
            d1: word(24),
            // Linux leaves these uninitialized for a no-data PPDU; NARF
            // decodes them as zero (no HE-MU-EXT RU/SIG-B data).
            d2: 0,
            d3: 0,
            d4: 0,
            first_subframe: false,
        };
        let band = if phy.channel > 14 {
            narf_wireless::association::channel::Band::Ghz5
        } else {
            narf_wireless::association::channel::Band::Ghz2
        };
        let mut out = self.fill(phy, band, 0)?;
        out.zero_length_psdu = Some(match info & 0xff {
            // RX_NO_DATA_INFO_TYPE_NDP
            2 => monitor::ZERO_LEN_PSDU_SOUNDING,
            // _MU_UNMATCHED, _TB_UNMATCHED
            3 | 4 => monitor::ZERO_LEN_PSDU_NOT_CAPTURED,
            _ => monitor::ZERO_LEN_PSDU_VENDOR,
        });
        // RX_NO_DATA_INFO_ERR_MSK != RX_NO_DATA_INFO_ERR_NONE.
        out.failed_plcp = (info >> 8) & 0xff != 0;
        // rate_n_flags carries two NSS bits; the RX vector carries NSTS.
        let rx_vec0 = word(28);
        out.encoding = match out.encoding {
            Encoding::Vht { mcs, .. } => Encoding::Vht {
                mcs,
                nss: ((rx_vec0 >> 27) & 7) as u8 + 1,
            },
            Encoding::He {
                mcs, dcm, gi, ru, ..
            } => Encoding::He {
                mcs,
                nss: ((rx_vec0 >> 23) & 7) as u8 + 1,
                dcm,
                gi,
                ru,
            },
            other => other,
        };
        monitor::encode_rx(&[], &out).ok()
    }

    /// `iwl_v3_rate_from_v2_v3`: move the v2 NSS bit4 to v3's bit5.
    fn rate_v3(&self, raw: u32) -> u32 {
        if self.rates_v3 {
            raw
        } else {
            (raw & !0x10) | ((raw & 0x10) << 1)
        }
    }

    /// Decode one REPLY_RX_MPDU_CMD payload from RX queue `queue` into a
    /// radiotap capture. CRC/overrun failures are dropped, as mac80211
    /// drops RX_FLAG_FAILED_FCS_CRC for a monitor without MNTR_FLAG_FCSFAIL.
    pub(super) fn capture(&mut self, payload: &[u8], queue: u8) -> Option<Vec<u8>> {
        let (prefix, status) = self.status(payload, queue)?;
        let (frame, fcs) = mpdu(payload, prefix)?;
        let mut status = status;
        status.fcs = fcs;
        monitor::encode_rx(&frame, &status).ok()
    }

    fn status(&mut self, payload: &[u8], queue: u8) -> Option<(usize, RxStatus)> {
        let prefix = match self.layout {
            Layout::V1 => 48,
            Layout::V3 => 64,
        };
        if payload.len() < prefix {
            return None;
        }
        let word = |at: usize| u32::from_le_bytes(payload[at..at + 4].try_into().unwrap());
        let status = word(12);
        if status & 3 != 3 {
            return None;
        }
        let phy = match self.layout {
            Layout::V1 => Phy {
                phy_info: u16::from_le_bytes([payload[5], payload[6]]),
                rate: self.rate_v3(word(28)),
                energy: (payload[32], payload[33]),
                channel: payload[34],
                gp2: word(36),
                tsf: u64::from_le_bytes(payload[40..48].try_into().unwrap()),
                d0: word(40),
                d1: word(44),
                d2: word(20),
                d3: word(24),
                d4: u16::from_le_bytes([payload[10], payload[11]]),
                first_subframe: false,
            },
            Layout::V3 => Phy {
                phy_info: u16::from_le_bytes([payload[5], payload[6]]),
                rate: self.rate_v3(word(36)),
                energy: (payload[40], payload[41]),
                channel: payload[42],
                gp2: word(44),
                tsf: u64::from_le_bytes(payload[48..56].try_into().unwrap()),
                d0: word(48),
                d1: word(52),
                d2: word(24),
                d3: word(20),
                d4: u16::from_le_bytes([payload[10], payload[11]]),
                first_subframe: false,
            },
        };
        let band = if self.band_in_rx {
            match payload[7] >> 6 {
                0 => narf_wireless::association::channel::Band::Ghz5,
                1 => narf_wireless::association::channel::Band::Ghz2,
                2 => narf_wireless::association::channel::Band::Ghz6,
                _ => return None,
            }
        } else if phy.channel > 14 {
            narf_wireless::association::channel::Band::Ghz5
        } else {
            narf_wireless::association::channel::Band::Ghz2
        };
        Some((prefix, self.fill(phy, band, queue)?))
    }

    /// `iwl_mvm_rx_fill_status` / `iwl_mld_rx_fill_status` for the PHY
    /// fields of one descriptor or no-data notification.
    fn fill(
        &mut self,
        mut phy: Phy,
        band: narf_wireless::association::channel::Band,
        queue: u8,
    ) -> Option<RxStatus> {
        let frequency = narf_wireless::association::channel::frequency_in(band, phy.channel)?;
        let two = band == narf_wireless::association::channel::Band::Ghz2;
        let format = (phy.rate >> 8) & 7;
        let encoding = encoding(phy.rate, two)?;
        let mut out = RxStatus::new(frequency, encoding);
        // mvm/mld iwl_mac_hw_set_radiotap.
        out.mcs_details |= monitor::MCS_HAVE_FEC | monitor::MCS_HAVE_STBC;
        out.vht_details |= monitor::VHT_KNOWN_STBC | monitor::VHT_KNOWN_BEAMFORMED;
        if format == 0 && phy.phy_info & PHY_SHORT_PREAMBLE != 0 {
            out.short_preamble = true;
        }
        if self.decoder == Decoder::Mvm && phy.phy_info & PHY_TSF_OVERLOAD == 0 {
            // TSF as indicated by the firmware is at INA time.
            out.mactime_plcp_start = Some(phy.tsf);
        }
        out.timestamp = Some(Timestamp {
            value: u64::from(phy.gp2),
            sixty_four_bit: false,
            units_pos: TIMESTAMP_UNITS_POS,
            accuracy: Some(TIMESTAMP_ACCURACY),
        });
        out.ampdu = match self.decoder {
            Decoder::Mvm => self.mvm_ampdu(&mut phy, queue),
            Decoder::Mld => self.mld_ampdu(&mut phy, format),
        };
        out.width_mhz = match (phy.rate >> 11) & 7 {
            0 => 20,
            1 => 40,
            2 => 80,
            3 => 160,
            4 => 320,
            _ => return None,
        };
        if format <= 1 {
            // mld: override BW, DUP may indicate a wider span.
            out.width_mhz = 20;
        }
        // mvm uses iwl_he_is_sgi for HE; mld reads RATE_MCS_SGI_MSK for
        // every non-CCK format.
        let sgi = if format == 4 && self.decoder == Decoder::Mvm {
            he_is_sgi(phy.rate)
        } else {
            phy.rate & (1 << 20) != 0
        };
        out.short_gi = format != 0 && sgi;
        out.ldpc = phy.rate & (1 << 16) != 0;
        if format >= 2 {
            out.stbc = ((phy.rate >> 17) & 1) as u8;
        }
        // iwl_mvm_get_signal_strength / iwl_mld_fill_signal.
        let energy = |e: u8| {
            if e == 0 {
                i8::MIN
            } else {
                -(e.min(128) as i16) as i8
            }
        };
        let (a, b) = (energy(phy.energy.0), energy(phy.energy.1));
        out.signal_dbm = Some(a.max(b));
        let chains = (phy.rate >> 14) & 3;
        if chains & 1 != 0 {
            out.chain_signal_dbm[0] = Some(a);
        }
        if chains & 2 != 0 {
            out.chain_signal_dbm[1] = Some(b);
        }
        let info_type = if phy.phy_info & PHY_TSF_OVERLOAD != 0 {
            phy.d1 >> 28
        } else {
            0
        };
        if format == 4 {
            self.he(&mut out, &phy, info_type, queue);
        }
        if self.decoder == Decoder::Mvm {
            out.lsig = lsig(info_type, phy.d1);
        }
        if format == 5 {
            out.tlvs = eht_tlv(phy.rate).ok()?;
        }
        Some(out)
    }

    /// `iwl_mvm_rx_mpdu_mq`: A-MPDU details on the default queue only.
    fn mvm_ampdu(&mut self, phy: &mut Phy, queue: u8) -> Option<Ampdu> {
        if queue != 0 || phy.phy_info & PHY_AMPDU == 0 {
            return None;
        }
        self.toggle(phy);
        Some(Ampdu {
            reference: self.ampdu_reference,
            ..Ampdu::default()
        })
    }

    /// `iwl_mld_rx_update_ampdu_data`: HE/EHT single frames still carry
    /// the A-MPDU EOF bit; the first subframe of a new A-MPDU reports it.
    fn mld_ampdu(&mut self, phy: &mut Phy, format: u32) -> Option<Ampdu> {
        let eof = phy.phy_info & PHY_EOF_INDICATION != 0;
        match format {
            0 | 1 => return None,
            2 | 3 if phy.phy_info & PHY_AMPDU == 0 => return None,
            2 | 3 => {}
            _ if phy.phy_info & PHY_AMPDU == 0 => {
                return Some(Ampdu {
                    eof_known: true,
                    eof,
                    ..Ampdu::default()
                })
            }
            _ => {}
        }
        self.toggle(phy);
        Some(Ampdu {
            reference: self.ampdu_reference,
            eof_known: phy.first_subframe,
            eof: phy.first_subframe && eof,
            ..Ampdu::default()
        })
    }

    fn toggle(&mut self, phy: &mut Phy) {
        let toggle = phy.phy_info & PHY_AMPDU_TOGGLE != 0;
        if toggle != self.ampdu_toggle {
            // Never zero, so a nonzero reference proves A-MPDU membership.
            self.ampdu_reference = self.ampdu_reference.wrapping_add(1).max(1);
            self.ampdu_toggle = toggle;
            phy.first_subframe = true;
        }
    }

    /// `iwl_mvm_rx_he` / `iwl_mld_rx_he`.
    fn he(&self, out: &mut RxStatus, phy: &Phy, info_type: u32, queue: u8) {
        let rate = phy.rate;
        let he_type = (rate >> 23) & 3;
        let mut he = [0u16; 6];
        // DATA_MCS/DCM/STBC/CODING known; GI/TXBF known.
        he[0] = 0x0020 | 0x0040 | 0x0200 | 0x0080;
        he[1] = 0x0002 | 0x0010;
        let mut he_mu = None;
        if self.decoder == Decoder::Mvm && matches!(info_type, 7 | 9) {
            // SIG_B_MCS/DCM/SYMS_USERS/COMP known; PUNC/BW known.
            he_mu = Some([
                0x0010 | 0x0040 | 0x8000 | 0x4000,
                0x0400 | 0x0004,
                0,
                0,
                0,
                0,
            ]);
        }
        if self.decoder == Decoder::Mvm && queue == 0 && phy.phy_info & PHY_AMPDU == 0 {
            // Report the A-MPDU EOF bit on single frames.
            out.ampdu = Some(Ampdu {
                eof_known: true,
                eof: phy.d0 & PHY_DATA0_HE_DELIM_EOF != 0,
                ..Ampdu::default()
            });
        }
        let mut ru = None;
        if self.decoder == Decoder::Mvm && phy.phy_info & PHY_TSF_OVERLOAD != 0 {
            decode_he_phy_data(phy, info_type, &mut he, he_mu.as_mut(), &mut ru);
        }
        if self.decoder == Decoder::Mvm
            && queue == 0
            && phy.phy_info & PHY_TSF_OVERLOAD != 0
            && phy.phy_info & PHY_AMPDU != 0
            && phy.first_subframe
        {
            if let Some(ampdu) = out.ampdu.as_mut() {
                ampdu.eof_known = true;
                // IWL_RX_PHY_DATA0_EHT_DELIM_EOF shares bit31.
                ampdu.eof = phy.d0 & PHY_DATA0_HE_DELIM_EOF != 0;
            }
        }
        if he_type == 1 && rate & (1 << 26) != 0 {
            ru = Some(2); // NL80211_RATE_INFO_HE_RU_ALLOC_106
        }
        if matches!(he_type, 0 | 1) {
            he[0] |= 0x4000; // BW_RU_ALLOC known; mac80211 fills it.
        }
        he[0] |= he_type as u16;
        if rate & (1 << 19) != 0 {
            he[4] |= 0x4000; // TXBF
        }
        let (gi, ltf) = match (rate >> 20) & 7 {
            0 => (
                if he_type == 3 { 1 } else { 0 },
                if he_type == 2 { 3 } else { 1 },
            ),
            1 => (if he_type == 3 { 1 } else { 0 }, 2),
            2 if he_type == 3 => (2, 3),
            2 => (1, 2),
            3 => (2, 3),
            4 => (0, 3),
            _ => (0, 0),
        };
        he[4] |= ltf << 6;
        let mut bytes = [0u8; 12];
        for (i, value) in he.iter().enumerate() {
            bytes[2 * i..2 * i + 2].copy_from_slice(&value.to_le_bytes());
        }
        out.he = Some(bytes);
        if let Some(mu) = he_mu {
            let mut bytes = [0u8; 12];
            for (i, value) in mu.iter().enumerate() {
                bytes[2 * i..2 * i + 2].copy_from_slice(&value.to_le_bytes());
            }
            out.he_mu = Some(bytes);
        }
        if let Encoding::He { mcs, nss, dcm, .. } = out.encoding {
            out.encoding = Encoding::He {
                mcs,
                nss,
                dcm,
                gi,
                ru,
            };
        }
    }
}

/// `iwl_he_is_sgi`: only SU/EXT-SU 4xLTF+0.8us counts as short GI.
fn he_is_sgi(rate: u32) -> bool {
    matches!((rate >> 23) & 3, 0 | 1) && (rate >> 20) & 7 == 4
}

/// The per-format `ieee80211_rx_status` rate fields
/// (`iwl_mvm_rx_fill_status`, `iwl_mld_set_rx_rate`).
fn encoding(rate: u32, two_ghz: bool) -> Option<Encoding> {
    let nss = (((rate >> 5) & 1) + 1) as u8;
    let mcs = (rate & 0x1f) as u8;
    Some(match (rate >> 8) & 7 {
        // iwl_mvm_legacy_hw_idx_to_mac80211_idx: CCK is not allowed in
        // the high bands. The iwlwifi band tables carry no ERP_G flag.
        0 => Encoding::Legacy {
            bitrate_100kbps: two_ghz
                .then(|| [10, 20, 55, 110].get((rate & 7) as usize).copied())
                .flatten(),
            erp_g: false,
        },
        1 => Encoding::Legacy {
            bitrate_100kbps: Some([60, 90, 120, 180, 240, 360, 480, 540][(rate & 7) as usize]),
            erp_g: false,
        },
        2 => Encoding::Ht {
            mcs: (((rate & 0x20) >> 2) | (rate & 7)) as u8,
            greenfield: false,
        },
        3 => Encoding::Vht { mcs, nss },
        4 => Encoding::He {
            mcs,
            nss,
            dcm: rate & (1 << 18) != 0,
            gi: 0,
            ru: None,
        },
        5 => Encoding::Eht { mcs, nss },
        _ => return None,
    })
}

/// `iwl_mvm_decode_he_phy_data` and `iwl_mvm_decode_he_phy_ru_alloc`,
/// `iwl_mvm_decode_he_mu_ext`: radiotap HE/HE-MU from the descriptor PHY
/// words a monitor (TSF_OVERLOAD) receive carries.
fn decode_he_phy_data(
    phy: &Phy,
    info_type: u32,
    he: &mut [u16; 6],
    mut he_mu: Option<&mut [u16; 6]>,
    ru: &mut Option<u8>,
) {
    let bits = |value: u32, mask: u32| (value & mask) >> mask.trailing_zeros();
    let (d0, d1, d2, d3, d4) = (phy.d0, phy.d1, phy.d2, phy.d3, u32::from(phy.d4));
    match info_type {
        6..=10 => {
            if info_type == 10 {
                he[0] |= 0x0400 | 0x0800 | 0x1000 | 0x2000;
                he[3] |= (bits(d2, 0x0000_000f)
                    | bits(d2, 0x0000_00f0) << 4
                    | bits(d2, 0x0000_0f00) << 8
                    | bits(d2, 0x0000_f000) << 12) as u16;
            }
            // HE common: LDPC_XSYMSEG/DOPPLER/BSS_COLOR known; PRE_FEC_PAD,
            // PE_DISAMBIG, TXOP, NUM_LTF_SYMS known.
            he[0] |= 0x0100 | 0x8000 | 0x0004;
            he[1] |= 0x0008 | 0x0020 | 0x0040 | 0x0004;
            he[2] |= bits(d0, 0x0000_00fc) as u16;
            if !matches!(info_type, 8 | 10) {
                he[0] |= 0x0010;
                he[2] |= (bits(d0, 0x0000_0002) as u16) << 7;
            }
            he[2] |= (bits(d0, 0x0010_0000) as u16) << 14;
            he[4] |= (bits(d0, 0x0060_0000) as u16) << 12;
            he[4] |= (bits(d0, 0x0080_0000) as u16) << 15;
            he[4] |= (bits(d1, 0x0000_00e0) as u16) << 8;
            he[5] |= (bits(d0, 0x000f_e000) as u16) << 8;
            he[5] |= (bits(d0, 0x0100_0000) as u16) << 4;
        }
        _ => return,
    }
    if matches!(info_type, 6 | 7 | 9) {
        he[0] |= 0x0400;
        he[3] |= bits(d0, 0x0000_0f00) as u16;
    }
    match info_type {
        7..=10 => {
            if let Some(mu) = he_mu.as_deref_mut() {
                if info_type == 9 {
                    mu[0] |= (bits(d4, 0x0100) as u16) << 5;
                    mu[0] |= bits(d4, 0x00f0) as u16;
                    mu[1] |= (bits(d4, 0x0600) as u16) << 8;
                    he_mu_ext(phy.rate, d2, d3, d4, mu);
                }
                if matches!(info_type, 9 | 7) {
                    mu[1] |= (bits(d1, 0x0000_001e) as u16) << 4;
                    mu[1] |= (bits(d1, 0x0000_0001) as u16) << 3;
                }
            }
            // iwl_mvm_decode_he_phy_ru_alloc.
            let alloc = bits(d1, 0x0000_fe00) as u8;
            let (kind, offset) = match alloc {
                0..=36 => (0, alloc),
                37..=52 => (1, alloc - 37),
                53..=60 => (2, alloc - 53),
                61..=64 => (3, alloc - 61),
                65..=66 => (4, alloc - 65),
                67 => (5, 0),
                68 => (6, 0),
                _ => (u8::MAX, 0),
            };
            if kind != u8::MAX {
                *ru = Some(kind);
            }
            he[0] |= 0x4000;
            he[1] |= (u16::from(offset) & 0x3f) << 8;
            he[1] |= 0x0001 | 0x4000;
            if d1 & 0x0000_0100 != 0 {
                he[1] |= 0x8000;
            }
            let width = ((phy.rate >> 11) & 7) as u16;
            if let Some(mu) = he_mu {
                mu[1] |= width & 3;
            } else if (phy.rate >> 23) & 3 == 3 {
                he[5] |= 0x0020 | ((width & 3) << 6);
            }
        }
        6 => {
            he[0] |= 0x0008;
            he[2] |= (bits(d0, 0x0000_0001) as u16) << 6;
        }
        _ => {}
    }
}

/// `iwl_mvm_decode_he_mu_ext`: SIG-B common RU allocation per channel.
fn he_mu_ext(rate: u32, d2: u32, d3: u32, d4: u32, mu: &mut [u16; 6]) {
    let mut ru = [0u8; 8];
    if d4 & 0x0004 != 0 {
        mu[0] |= 0x0100 | 0x1000;
        mu[0] |= ((d4 & 0x0001) as u16) << 13;
        ru[0] = d2 as u8;
        ru[1] = d3 as u8;
        ru[2] = (d2 >> 8) as u8;
        ru[3] = (d3 >> 8) as u8;
    }
    if d4 & 0x0008 != 0 && (rate >> 11) & 3 != 0 {
        mu[0] |= 0x0200 | 0x0080;
        mu[1] |= (((d4 >> 1) & 1) as u16) << 11;
        ru[4] = (d2 >> 16) as u8;
        ru[5] = (d3 >> 16) as u8;
        ru[6] = (d2 >> 24) as u8;
        ru[7] = (d3 >> 24) as u8;
    }
    for (i, pair) in ru.chunks_exact(2).enumerate() {
        mu[2 + i] |= u16::from_le_bytes([pair[0], pair[1]]);
    }
}

/// `iwl_mvm_decode_lsig`: the L-SIG length the descriptor carries for
/// non-legacy PPDUs.
fn lsig(info_type: u32, d1: u32) -> Option<[u8; 4]> {
    if !matches!(info_type, 3..=14) {
        return None;
    }
    let mut out = [0u8; 4];
    out[0..2].copy_from_slice(&0x0002u16.to_le_bytes());
    out[2..4].copy_from_slice(&((((d1 >> 16) & 0xfff) as u16) << 4).to_le_bytes());
    Some(out)
}

/// `iwl_mld_rx_eht` for a data frame without the PHY notification: the
/// EHT TLV with known GI/LTF and one user_info word from rate_n_flags.
fn eht_tlv(rate: u32) -> Result<Vec<u8>, monitor::Error> {
    let he_type = (rate >> 23) & 3;
    let (gi, ltf) = match (rate >> 20) & 7 {
        0 if he_type == 3 => (Some(1), 1),
        0 => (Some(0), 2),
        1 => (Some(1), 2),
        2 if he_type == 3 => (Some(2), 3),
        2 => (Some(0), 3),
        3 if he_type != 3 => (Some(2), 3),
        _ => (None, 0),
    };
    let mut known = 0u32;
    let mut data0 = 0u32;
    if let Some(gi) = gi {
        known |= 0x0000_0004;
        data0 |= (ltf << 9) | (gi << 7);
    }
    let mut user = 0x0000_0002 | 0x0000_0004 | 0x0000_0010 | 0x0000_0020 | 0x0000_0080;
    if rate & (1 << 19) != 0 {
        user |= 0x2000_0000;
    }
    if rate & (1 << 16) != 0 {
        user |= 0x0008_0000;
    }
    user |= (rate & 0xf) << 20;
    user |= ((rate >> 5) & 1) << 24;
    let mut body = Vec::new();
    body.try_reserve_exact(44)
        .map_err(|_| monitor::Error::Allocation)?;
    body.extend_from_slice(&known.to_le_bytes());
    body.extend_from_slice(&data0.to_le_bytes());
    body.resize(40, 0);
    body.extend_from_slice(&user.to_le_bytes());
    monitor::tlv(34, &body)
}

/// The original MPDU without the firmware's alignment pad. In monitor
/// mode Linux sets RX_INCLUDES_FCS and keeps the trailer as the FCS; an
/// exactly four-octet trailer is retained and flagged, any other trailer
/// length is stripped.
fn mpdu(payload: &[u8], prefix: usize) -> Option<(Vec<u8>, bool)> {
    let len = usize::from(u16::from_le_bytes([payload[0], payload[1]]));
    let raw = payload.get(prefix..prefix.checked_add(len)?)?;
    let pad = if payload[3] & 0x20 != 0 { 2 } else { 0 };
    let trailer = usize::from(payload[2] >> 4) * 2;
    let header = monitor::header_len(raw)?;
    if raw.len() < header + pad + trailer {
        return None;
    }
    let end = if trailer == 4 {
        raw.len()
    } else {
        raw.len() - trailer
    };
    let mut frame = Vec::new();
    frame.try_reserve_exact(end - pad).ok()?;
    frame.extend_from_slice(&raw[..header]);
    frame.extend_from_slice(&raw[header + pad..end]);
    Some((frame, trailer == 4))
}

#[cfg(any(test, feature = "kernel-test"))]
#[path = "monitor_rx_tests.rs"]
mod tests;
