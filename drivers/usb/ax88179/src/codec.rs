// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! AX88179 wire codec, shared by both builds.
//!
//! Pure fixed-buffer parsing/encoding, no I/O and no
//! allocation: the built-in driver (`narf-drivers-usb`'s
//! `ax88179`) and the loadable `.ko` (`crate::module_probe`)
//! program exactly the same values. Register facts are
//! driver-observed against Linux
//! `drivers/net/usb/ax88179_178a.c` (see the built-in module
//! docs for the grounding audit, #788); nothing here is
//! transcribed from that source.

/// The one admitted part (built-in `MATCHES` parity): ASIX
/// AX88179 reference PID. Further PIDs are a follow-up once
/// 1790 is proven on silicon.
pub const AX_VENDOR_ID: u16 = 0x0B95;
pub const AX_PRODUCT_ID: u16 = 0x1790;

// ── Vendor control transport ───────────────────────────────────

/// `bRequest` access classes (Linux `ax88179_178a.c`).
pub const AX_ACCESS_MAC: u8 = 0x01;
pub const AX_ACCESS_PHY: u8 = 0x02;
pub const AX_ACCESS_EEPROM: u8 = 0x04;
pub const AX_ACCESS_EFUS: u8 = 0x05;
pub const AX_RELOAD_EEPROM_EFUSE: u8 = 0x06;
/// `bmRequestType` for vendor reads/writes (device recipient).
pub const AX_REQT_READ: u8 = 0xC0;
pub const AX_REQT_WRITE: u8 = 0x40;

// ── MAC register map (driver-observed) ─────────────────────────

/// RX control + bits.
pub const AX_RX_CTL: u16 = 0x0B;
pub const AX_RX_CTL_DROPCRCERR: u16 = 0x0100;
pub const AX_RX_CTL_IPE: u16 = 0x0200;
pub const AX_RX_CTL_START: u16 = 0x0080;
pub const AX_RX_CTL_AP: u16 = 0x0020;
pub const AX_RX_CTL_AM: u16 = 0x0010;
pub const AX_RX_CTL_AMALL: u16 = 0x0002;
pub const AX_RX_CTL_AB: u16 = 0x0008;
pub const AX_RX_CTL_PRO: u16 = 0x0001;
pub const AX_RX_CTL_STOP: u16 = 0x0000;
/// RX control programmed by the reset sequence.
pub const AX_RX_CTL_RESET: u16 = AX_RX_CTL_DROPCRCERR
    | AX_RX_CTL_IPE
    | AX_RX_CTL_START
    | AX_RX_CTL_AP
    | AX_RX_CTL_AMALL
    | AX_RX_CTL_AB;
/// Station address, 6 bytes, read via MAC access. The chip
/// resolves EEPROM/EFUSE internally; this register is the
/// only station-address source either build uses.
pub const AX_NODE_ID: u16 = 0x10;
/// Medium status / mode + bits.
pub const AX_MEDIUM_STATUS_MODE: u16 = 0x22;
pub const AX_MEDIUM_GIGAMODE: u16 = 0x01;
pub const AX_MEDIUM_FULL_DUPLEX: u16 = 0x02;
pub const AX_MEDIUM_RXFLOW_CTRLEN: u16 = 0x10;
pub const AX_MEDIUM_TXFLOW_CTRLEN: u16 = 0x20;
pub const AX_MEDIUM_RECEIVE_EN: u16 = 0x0100;
pub const AX_MEDIUM_EN_125MHZ: u16 = 0x08;
pub const AX_MEDIUM_PS: u16 = 0x200;
/// Monitor mode + bits.
pub const AX_MONITOR_MOD: u16 = 0x24;
pub const AX_MONITOR_MODE_RWLC: u8 = 0x02;
pub const AX_MONITOR_MODE_RWMP: u8 = 0x04;
pub const AX_MONITOR_MODE_PMEPOL: u8 = 0x20;
pub const AX_MONITOR_MODE_PMETYPE: u8 = 0x40;
/// PHY power / reset control + bits.
pub const AX_PHYPWR_RSTCTL: u16 = 0x26;
pub const AX_PHYPWR_RSTCTL_BZ: u16 = 0x0010;
pub const AX_PHYPWR_RSTCTL_IPRL: u16 = 0x0020;
pub const AX_PHYPWR_RSTCTL_AT: u16 = 0x1000;
/// RX bulk-IN queue control.
pub const AX_RX_BULKIN_QCTRL: u16 = 0x2E;
/// Clock select + bits.
pub const AX_CLK_SELECT: u16 = 0x33;
pub const AX_CLK_SELECT_BCS: u8 = 0x01;
pub const AX_CLK_SELECT_ACS: u8 = 0x02;
pub const AX_CLK_SELECT_ULR: u8 = 0x08;
/// Pause watermarks.
pub const AX_PAUSE_WATERLVL_LOW: u16 = 0x54;
pub const AX_PAUSE_WATERLVL_HIGH: u16 = 0x55;
/// Checksum offload controls.
pub const AX_RXCOE_CTL: u16 = 0x34;
pub const AX_TXCOE_CTL: u16 = 0x35;
pub const AX_COE_IP: u8 = 0x01;
pub const AX_COE_TCP: u8 = 0x02;
pub const AX_COE_UDP: u8 = 0x04;
pub const AX_COE_TCPV6: u8 = 0x20;
pub const AX_COE_UDPV6: u8 = 0x40;
/// Multicast filter register / geometry.
pub const AX_MULFLTARY: u16 = 0x16;
pub const AX_MCAST_FLTSIZE: usize = 8;
pub const AX_MAX_MCAST: usize = 64;

// ── Link status ────────────────────────────────────────────────

/// Link bit in the interrupt event's first word.
pub const AX_INT_PPLS_LINK: u32 = 1 << 16;
/// USB link-status byte register + speed bits.
pub const AX_PHYSICAL_LINK_STATUS: u16 = 0x02;
pub const AX_USB_SS: u8 = 0x04;
pub const AX_USB_HS: u8 = 0x02;
/// PHY status page (Clause 22 vendor page).
pub const GMII_PHY_PHYSR: u16 = 0x11;
pub const GMII_PHY_PHYSR_SMASK: u16 = 0xC000;
pub const GMII_PHY_PHYSR_GIGA: u16 = 0x8000;
pub const GMII_PHY_PHYSR_100: u16 = 0x4000;
pub const GMII_PHY_PHYSR_FULL: u16 = 0x2000;
pub const GMII_PHY_PHYSR_LINK: u16 = 0x0400;
/// Bulk-IN queue table by link/USB speed; entry [0] is the
/// reset-programmed value.
pub const AX_RX_BULKIN_SIZE: &[[u8; 5]] = &[
    [0x07, 0x4F, 0x00, 0x12, 0xFF],
    [0x07, 0x20, 0x03, 0x16, 0xFF],
    [0x07, 0xAE, 0x07, 0x18, 0xFF],
    [0x07, 0xCC, 0x4C, 0x18, 0x08],
];
/// TX FIFO quiesce poll request/bit (driver-observed).
pub const AX_TX_FIFO_STATUS_REQ: u8 = 0x81;
pub const AX_TX_FIFO_STATUS_VALUE: u16 = 0x8C;
pub const AX_TX_FIFO_BUSY: u32 = 0x4000_0000;

// ── PHY (IEEE 802.3 Clause 22) ─────────────────────────────────

pub const AX_PHY_ID: u16 = 0x03;
pub const MII_BMCR: u16 = 0x00;
pub const MII_BMSR: u16 = 0x01;
pub const BMCR_ANENABLE: u16 = 0x1000;
pub const BMCR_ANRESTART: u16 = 0x0200;
pub const BMSR_LSTATUS: u16 = 0x0004;

// ── RX metadata ────────────────────────────────────────────────

pub const AX_RXHDR_L3CSUM_ERR: u32 = 2;
pub const AX_RXHDR_L4CSUM_ERR: u32 = 1;
pub const AX_RXHDR_CRC_ERR: u32 = 1 << 29;
pub const AX_RXHDR_DROP_ERR: u32 = 1 << 31;
/// RX bulk buffer size (Linux reset `rx_urb_size = 1024*20`).
pub const AX_RX_BUF_LEN: usize = 20 * 1024;
const ETH_HLEN: usize = 14;

// ── SETUP packing ──────────────────────────────────────────────

/// MAC access: `wValue` = register, `wIndex` = byte count.
pub fn ax_mac_setup(read: bool, reg: u16, len: u16) -> (u8, u8, u16, u16) {
    (
        if read { AX_REQT_READ } else { AX_REQT_WRITE },
        AX_ACCESS_MAC,
        reg,
        len,
    )
}

/// PHY access: `wValue` = PHY id, `wIndex` = register.
pub fn ax_phy_setup(read: bool, reg: u16) -> (u8, u8, u16, u16) {
    (
        if read { AX_REQT_READ } else { AX_REQT_WRITE },
        AX_ACCESS_PHY,
        AX_PHY_ID,
        reg,
    )
}

/// EEPROM access: `wValue` = word address, `wIndex` = 1
/// (driver-observed auto-detach read packing).
pub fn ax_eeprom_setup(read: bool, word: u16) -> (u8, u8, u16, u16) {
    (
        if read { AX_REQT_READ } else { AX_REQT_WRITE },
        AX_ACCESS_EEPROM,
        word,
        1,
    )
}

/// Linux `is_valid_ether_addr`: unicast, not all-zero.
pub fn mac_is_valid(mac: &[u8; 6]) -> bool {
    mac[0] & 0x01 == 0 && mac.iter().any(|b| *b != 0)
}

/// TX segment header: `tx_hdr1` = frame length LE, `tx_hdr2`
/// = 0 (no TSO) plus the `0x80008000` padding flag when
/// `(len + 8) % maxpacket == 0`. A zero `max_packet`
/// disables the flag rather than dividing by zero.
pub fn tx_header(frame_len: usize, max_packet: u16) -> [u8; 8] {
    let mut hdr2: u32 = 0;
    if max_packet > 0 && (frame_len + 8) % (max_packet as usize) == 0 {
        hdr2 |= 0x8000_8000;
    }
    let mut out = [0u8; 8];
    out[..4].copy_from_slice(&(frame_len as u32).to_le_bytes());
    out[4..].copy_from_slice(&hdr2.to_le_bytes());
    out
}

/// One frame located in an RX aggregation buffer.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct RxFrame {
    pub offset: usize,
    pub len: usize,
}

/// Walk an RX aggregation buffer (Linux `ax88179_rx_fixup`
/// algorithm): trailing `rx_hdr` = `pkt_cnt` (low half) +
/// `hdr_off` (high half); per-packet metadata `pkt_len` =
/// bits 16–28 including the 2-byte IP-alignment
/// pseudo-header, frames padded to 8-byte boundaries, dummy
/// headers (`pkt_len == 0`) skipped, CRC/DROP-error and runt
/// entries dropped (counted in `dropped`), a truncated entry
/// stops the walk keeping prior frames. A metadata array
/// past the buffer, zero `pkt_cnt`, or a short buffer yields
/// no frames (fail-closed).
#[derive(Debug)]
pub struct RxWalk<'a> {
    buf: &'a [u8],
    pkt_cnt: usize,
    hdr_off: usize,
    index: usize,
    cursor: usize,
    pub dropped: usize,
}

impl<'a> RxWalk<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        let mut walk = Self {
            buf,
            pkt_cnt: 0,
            hdr_off: 0,
            index: 0,
            cursor: 0,
            dropped: 0,
        };
        if buf.len() < 4 {
            return walk;
        }
        let body_len = buf.len() - 4;
        let rx_hdr = u32::from_le_bytes([
            buf[body_len],
            buf[body_len + 1],
            buf[body_len + 2],
            buf[body_len + 3],
        ]);
        let pkt_cnt = (rx_hdr & 0xFFFF) as usize;
        let hdr_off = (rx_hdr >> 16) as usize;
        if pkt_cnt == 0
            || pkt_cnt
                .checked_mul(4)
                .is_none_or(|m| m + hdr_off > body_len)
        {
            return walk;
        }
        walk.pkt_cnt = pkt_cnt;
        walk.hdr_off = hdr_off;
        walk
    }
}

impl Iterator for RxWalk<'_> {
    type Item = RxFrame;
    fn next(&mut self) -> Option<RxFrame> {
        while self.index < self.pkt_cnt {
            let woff = self.hdr_off + self.index * 4;
            self.index += 1;
            let word_bytes = self.buf.get(woff..woff + 4)?;
            let word =
                u32::from_le_bytes([word_bytes[0], word_bytes[1], word_bytes[2], word_bytes[3]]);
            let pkt_len = ((word >> 16) & 0x1FFF) as usize;
            if pkt_len == 0 {
                continue; // Dummy header: consumes no data.
            }
            let padded = (pkt_len + 7) & !7;
            if padded > self.hdr_off - self.cursor {
                self.dropped += 1;
                self.index = self.pkt_cnt; // Truncated: stop.
                return None;
            }
            let frame = RxFrame {
                offset: self.cursor + 2,
                len: pkt_len.saturating_sub(2),
            };
            self.cursor += padded;
            if word & (AX_RXHDR_CRC_ERR | AX_RXHDR_DROP_ERR) != 0 || pkt_len < 2 + ETH_HLEN {
                self.dropped += 1;
                continue;
            }
            return Some(frame);
        }
        None
    }
}

/// Decode one interrupt-IN transfer: two LE words, link is
/// bit 16 of the first; shorter than 8 bytes carries no event.
pub fn ax_interrupt_link(buf: &[u8]) -> Option<bool> {
    if buf.len() < 8 {
        return None;
    }
    let intdata1 = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
    Some(intdata1 & AX_INT_PPLS_LINK != 0)
}

/// Ethernet CRC for the multicast filter (Linux `ether_crc`:
/// `bitrev32(crc32_le(~0, addr, 6))`, no final inversion).
pub fn ax_ether_crc(addr: &[u8; 6]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &b in addr.iter() {
        crc ^= b as u32;
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
        }
    }
    crc.reverse_bits()
}

/// Multicast programming (Linux `ax88179_set_multicast`):
/// (promiscuous, all-multicast, addresses) → (RX control,
/// filter). Promiscuous wins over all-multicast; more than
/// `AX_MAX_MCAST` addresses accept all multicast.
pub fn ax_multicast_program(
    promiscuous: bool,
    all_multicast: bool,
    addrs: &[[u8; 6]],
) -> (u16, Option<[u8; AX_MCAST_FLTSIZE]>) {
    let base = AX_RX_CTL_START | AX_RX_CTL_AB | AX_RX_CTL_IPE;
    if promiscuous {
        (base | AX_RX_CTL_PRO, None)
    } else if all_multicast || addrs.len() > AX_MAX_MCAST {
        (base | AX_RX_CTL_AMALL, None)
    } else if addrs.is_empty() {
        (base, None)
    } else {
        let mut filter = [0u8; AX_MCAST_FLTSIZE];
        for addr in addrs {
            let bits = ax_ether_crc(addr) >> 26;
            filter[(bits >> 3) as usize] |= 1 << (bits & 7);
        }
        (base | AX_RX_CTL_AM, Some(filter))
    }
}

// ── Reset program ──────────────────────────────────────────────

/// One fixed reset write: register + payload (`wIndex` =
/// payload length, the MAC packing rule).
#[derive(Debug)]
pub struct AxMacWrite {
    pub reg: u16,
    pub data: &'static [u8],
}

/// Before clock select: PHY power up, then IPRL. 500 ms wait
/// follows (built-in parity).
pub const RESET_PRE: &[AxMacWrite] = &[
    AxMacWrite {
        reg: AX_PHYPWR_RSTCTL,
        data: &[0x00, 0x00],
    },
    AxMacWrite {
        reg: AX_PHYPWR_RSTCTL,
        data: &[0x20, 0x00],
    },
];
/// Clock select (ACS | BCS). 200 ms wait follows.
pub const RESET_CLK: AxMacWrite = AxMacWrite {
    reg: AX_CLK_SELECT,
    data: &[AX_CLK_SELECT_ACS | AX_CLK_SELECT_BCS],
};
/// After the MAC read: bulk-IN queue, pause watermarks,
/// checksum offload controls, RX control, monitor mode,
/// medium mode (giga + full-duplex + flow + receive enable).
pub const RESET_POST: &[AxMacWrite] = &[
    AxMacWrite {
        reg: AX_RX_BULKIN_QCTRL,
        data: &[0x07, 0x4F, 0x00, 0x12, 0xFF],
    },
    AxMacWrite {
        reg: AX_PAUSE_WATERLVL_HIGH,
        data: &[0x34],
    },
    AxMacWrite {
        reg: AX_PAUSE_WATERLVL_LOW,
        data: &[0x52],
    },
    AxMacWrite {
        reg: AX_RXCOE_CTL,
        data: &[AX_COE_IP | AX_COE_TCP | AX_COE_UDP | AX_COE_TCPV6 | AX_COE_UDPV6],
    },
    AxMacWrite {
        reg: AX_TXCOE_CTL,
        data: &[AX_COE_IP | AX_COE_TCP | AX_COE_UDP | AX_COE_TCPV6 | AX_COE_UDPV6],
    },
    AxMacWrite {
        reg: AX_RX_CTL,
        data: &[(AX_RX_CTL_RESET as u8), ((AX_RX_CTL_RESET >> 8) as u8)],
    },
    AxMacWrite {
        reg: AX_MONITOR_MOD,
        data: &[AX_MONITOR_MODE_PMETYPE | AX_MONITOR_MODE_PMEPOL | AX_MONITOR_MODE_RWMP],
    },
    AxMacWrite {
        reg: AX_MEDIUM_STATUS_MODE,
        data: &[
            (AX_MEDIUM_RECEIVE_EN
                | AX_MEDIUM_TXFLOW_CTRLEN
                | AX_MEDIUM_RXFLOW_CTRLEN
                | AX_MEDIUM_FULL_DUPLEX
                | AX_MEDIUM_GIGAMODE) as u8,
            ((AX_MEDIUM_RECEIVE_EN
                | AX_MEDIUM_TXFLOW_CTRLEN
                | AX_MEDIUM_RXFLOW_CTRLEN
                | AX_MEDIUM_FULL_DUPLEX
                | AX_MEDIUM_GIGAMODE)
                >> 8) as u8,
        ],
    },
];

/// One accepted function from a configuration descriptor:
/// the vendor-specific (0xFF) interface's bulk pair plus its
/// optional interrupt-IN endpoint (the built-in finder rule,
/// last descriptor wins per slot).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Function {
    pub config_value: u8,
    pub bulk_in_ep: u8,
    pub bulk_out_ep: u8,
    pub bulk_in_max_packet: u16,
    pub bulk_out_max_packet: u16,
    /// Interrupt-IN endpoint address, 0 when absent (bind
    /// still succeeds; no link-status channel).
    pub notify_ep: u8,
}

pub fn find_function(cfg: &[u8]) -> Option<Function> {
    let config_value = if cfg.len() >= 9 && cfg[1] == 0x02 {
        cfg[5]
    } else {
        1
    };
    let mut in_vendor = false;
    let mut bulk_in = (0u8, 0u16);
    let mut bulk_out = (0u8, 0u16);
    let mut notify_ep = 0u8;
    let mut i = 0usize;
    while i + 2 <= cfg.len() {
        let len = cfg[i] as usize;
        if len < 2 || i + len > cfg.len() {
            break;
        }
        let desc = &cfg[i..i + len];
        match desc[1] {
            0x04 if len >= 9 => in_vendor = desc[5] == 0xFF,
            0x05 if in_vendor && len >= 7 => {
                let max_packet = u16::from_le_bytes([desc[4], desc[5]]) & 0x07FF;
                match (desc[3] & 0x03, desc[2] & 0x80 != 0) {
                    (2, true) => bulk_in = (desc[2], max_packet),
                    (2, false) => bulk_out = (desc[2], max_packet),
                    (3, true) => notify_ep = desc[2],
                    _ => {}
                }
            }
            _ => {}
        }
        i += len;
    }
    if bulk_in.0 == 0 || bulk_out.0 == 0 || bulk_in.1 == 0 || bulk_out.1 == 0 {
        return None;
    }
    Some(Function {
        config_value,
        bulk_in_ep: bulk_in.0,
        bulk_out_ep: bulk_out.0,
        bulk_in_max_packet: bulk_in.1,
        bulk_out_max_packet: bulk_out.1,
        notify_ep,
    })
}

#[cfg(test)]
mod tests {
    extern crate alloc;
    use super::*;
    use alloc::vec::Vec;

    #[test]
    fn setup_packing_and_reset_tables() {
        assert_eq!(ax_mac_setup(false, AX_PHYPWR_RSTCTL, 2), (0x40, 1, 0x26, 2));
        assert_eq!(ax_mac_setup(true, AX_NODE_ID, 6), (0xC0, 1, 0x10, 6));
        assert_eq!(ax_phy_setup(true, MII_BMCR), (0xC0, 2, 3, 0));
        assert_eq!(ax_eeprom_setup(true, 0x43), (0xC0, 4, 0x43, 1));
        assert_eq!(RESET_PRE.len(), 2);
        assert_eq!(RESET_CLK.data, &[0x03]);
        assert_eq!(RESET_POST.len(), 8);
        assert_eq!(RESET_POST[5].reg, AX_RX_CTL);
        assert_eq!(
            u16::from_le_bytes([RESET_POST[5].data[0], RESET_POST[5].data[1]]),
            AX_RX_CTL_RESET
        );
        assert!(mac_is_valid(&[0x00, 0x0B, 0x95, 1, 2, 3]));
        assert!(!mac_is_valid(&[0; 6]));
        assert!(!mac_is_valid(&[0x01, 0, 0, 0, 0, 1]));
    }

    #[test]
    fn tx_header_padding_flag() {
        // (504 + 8) % 512 == 0 -> padding flag set.
        let h = tx_header(504, 512);
        assert_eq!(u32::from_le_bytes([h[0], h[1], h[2], h[3]]), 504);
        assert_eq!(u32::from_le_bytes([h[4], h[5], h[6], h[7]]), 0x8000_8000);
        assert_eq!(tx_header(60, 512)[4..], [0, 0, 0, 0]);
        assert_eq!(tx_header(504, 0)[4..], [0, 0, 0, 0]);
    }

    fn aggregate(frames: &[(&[u8], u32)]) -> Vec<u8> {
        // frames: (payload, extra metadata bits). Layout: data
        // region, metadata array, trailing rx_hdr.
        let mut data = Vec::new();
        let mut meta = Vec::new();
        for (payload, bits) in frames {
            let pkt_len = payload.len() + 2;
            data.extend_from_slice(&[0, 0]); // pseudo-header
            data.extend_from_slice(payload);
            while data.len() % 8 != 0 {
                data.push(0);
            }
            meta.extend_from_slice(&(((pkt_len as u32) << 16) | bits).to_le_bytes());
        }
        let hdr_off = data.len() as u32;
        data.extend_from_slice(&meta);
        let rx_hdr = hdr_off << 16 | frames.len() as u32;
        data.extend_from_slice(&rx_hdr.to_le_bytes());
        data
    }

    #[test]
    fn rx_walk_frames_dummies_and_errors() {
        let frame = [0xAAu8; 60];
        let buf = aggregate(&[(&frame, 0), (&frame, AX_RXHDR_DROP_ERR), (&frame, 0)]);
        let mut walk = RxWalk::new(&buf);
        let got: Vec<RxFrame> = walk.by_ref().collect();
        assert_eq!(got.len(), 2);
        assert_eq!(got[0], RxFrame { offset: 2, len: 60 });
        assert_eq!(walk.dropped, 1);
        // Dummy header + zero pkt_cnt + truncated metadata.
        let mut buf = aggregate(&[(&frame, 0)]);
        let n = buf.len();
        buf[n - 8..n - 4].copy_from_slice(&0u32.to_le_bytes());
        assert_eq!(RxWalk::new(&buf).count(), 0);
        assert_eq!(RxWalk::new(&[0u8; 3]).count(), 0);
        let mut buf = aggregate(&[(&frame, 0)]);
        let n = buf.len();
        buf[n - 4..].copy_from_slice(&(0xFFFFu32 << 16 | 1).to_le_bytes());
        assert_eq!(RxWalk::new(&buf).count(), 0);
    }

    #[test]
    fn find_function_vendor_interface() {
        #[rustfmt::skip]
        let cfg: &[u8] = &[
            9, 2, 0, 0, 1, 1, 0, 0x80, 0x32,
            9, 4, 0, 0, 3, 0xFF, 0xFF, 0, 0,
            7, 5, 0x81, 2, 0, 4, 0,
            7, 5, 0x02, 2, 0, 4, 0,
            7, 5, 0x83, 3, 8, 0, 8,
        ];
        let f = find_function(cfg).expect("function");
        assert_eq!(
            (f.bulk_in_ep, f.bulk_out_ep, f.notify_ep),
            (0x81, 0x02, 0x83)
        );
        assert_eq!(f.bulk_out_max_packet, 1024);
        let mut bad = cfg.to_vec();
        bad[9 + 5] = 0x02; // not vendor class
        assert!(find_function(&bad).is_none());
        assert_eq!(ax_interrupt_link(&[0, 0, 1, 0, 0, 0, 0, 0]), Some(true));
        assert_eq!(ax_interrupt_link(&[0; 8]), Some(false));
        assert_eq!(ax_interrupt_link(&[0; 4]), None);
    }

    #[test]
    fn multicast_program_modes() {
        assert_eq!(ax_multicast_program(true, false, &[]).1, None);
        let (ctl, filter) = ax_multicast_program(false, false, &[[0x01, 0x00, 0x5E, 0, 0, 1]]);
        assert!(ctl & AX_RX_CTL_AM != 0);
        assert!(filter.is_some_and(|f| f.iter().any(|b| *b != 0)));
    }
}
