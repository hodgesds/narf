// SPDX-License-Identifier: (GPL-2.0-only WITH Linux-syscall-note) AND (GPL-2.0-or-later WITH Linux-syscall-note) AND GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux sources for portions of this file:
// - include/uapi/linux/xfrm.h (GPL-2.0-only WITH Linux-syscall-note)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/include/uapi/linux/xfrm.h
//   Original authors: none named in the Linux source file header at v7.3-rc4 — see history: https://github.com/torvalds/linux/commits/v7.3-rc4/include/uapi/linux/xfrm.h
// - include/uapi/linux/udp.h (GPL-2.0-or-later WITH Linux-syscall-note)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/include/uapi/linux/udp.h
//   Original authors: Fred N. van Kempen
// Modified for NARF. Attribution updated 2026-12-15.
// License texts are in the repository LICENSES directory.

//! The NETLINK_XFRM wire ABI (`include/uapi/linux/xfrm.h`): message
//! types, attribute numbers, multicast groups and the fixed structures,
//! with their 64-bit layouts (x86_64 and aarch64 agree: natural
//! alignment, `__u64` aligned to 8). Netlink structures are host-endian;
//! fields Linux declares `__be16` / `__be32` (ports, SPIs) are kept in
//! network order on the wire and converted at the parse boundary.

use alloc::vec::Vec;

/// `AF_INET` / `AF_INET6` / `AF_UNSPEC`.
pub const AF_UNSPEC: u16 = 0;
pub const AF_INET: u16 = 2;
pub const AF_INET6: u16 = 10;

/// `IPPROTO_*` the xfrm layer distinguishes.
pub const IPPROTO_IPIP: u8 = 4;
pub const IPPROTO_TCP: u8 = 6;
pub const IPPROTO_UDP: u8 = 17;
pub const IPPROTO_IPV6: u8 = 41;
pub const IPPROTO_ROUTING: u8 = 43;
pub const IPPROTO_FRAGMENT: u8 = 44;
pub const IPPROTO_GRE: u8 = 47;
pub const IPPROTO_ESP: u8 = 50;
pub const IPPROTO_AH: u8 = 51;
pub const IPPROTO_ICMPV6: u8 = 58;
pub const IPPROTO_NONE: u8 = 59;
pub const IPPROTO_DSTOPTS: u8 = 60;
pub const IPPROTO_ICMP: u8 = 1;
pub const IPPROTO_HOPOPTS: u8 = 0;
pub const IPPROTO_MH: u8 = 135;
pub const IPPROTO_BEETPH: u8 = 94;
pub const IPPROTO_COMP: u8 = 108;
pub const IPPROTO_SCTP: u8 = 132;
pub const IPPROTO_UDPLITE: u8 = 136;
/// `IPSEC_PROTO_ANY` (`include/uapi/linux/ipsec.h`).
pub const IPSEC_PROTO_ANY: u8 = 255;

/// `XFRM_MODE_*`.
pub const XFRM_MODE_TRANSPORT: u8 = 0;
pub const XFRM_MODE_TUNNEL: u8 = 1;
pub const XFRM_MODE_ROUTEOPTIMIZATION: u8 = 2;
pub const XFRM_MODE_IN_TRIGGER: u8 = 3;
pub const XFRM_MODE_BEET: u8 = 4;
pub const XFRM_MODE_IPTFS: u8 = 5;
pub const XFRM_MODE_MAX: u8 = 6;

/// `XFRM_POLICY_*` directions and actions.
pub const XFRM_POLICY_IN: u8 = 0;
pub const XFRM_POLICY_OUT: u8 = 1;
pub const XFRM_POLICY_FWD: u8 = 2;
pub const XFRM_POLICY_MAX: u8 = 3;
pub const XFRM_POLICY_ALLOW: u8 = 0;
pub const XFRM_POLICY_BLOCK: u8 = 1;
pub const XFRM_POLICY_LOCALOK: u8 = 1;
pub const XFRM_POLICY_ICMP: u8 = 2;
pub const XFRM_POLICY_TYPE_MAIN: u8 = 0;
pub const XFRM_POLICY_TYPE_SUB: u8 = 1;
pub const XFRM_POLICY_TYPE_ANY: u8 = 255;
/// `XFRM_SHARE_*`.
pub const XFRM_SHARE_UNIQUE: u8 = 3;
/// `XFRM_USERPOLICY_*` default actions.
pub const XFRM_USERPOLICY_UNSPEC: u8 = 0;
pub const XFRM_USERPOLICY_BLOCK: u8 = 1;
pub const XFRM_USERPOLICY_ACCEPT: u8 = 2;
/// `XFRM_SA_DIR_*`.
pub const XFRM_SA_DIR_IN: u8 = 1;
pub const XFRM_SA_DIR_OUT: u8 = 2;

/// `xfrm_usersa_info.flags` (`XFRM_STATE_*`).
pub const XFRM_STATE_NOECN: u8 = 1;
pub const XFRM_STATE_DECAP_DSCP: u8 = 2;
pub const XFRM_STATE_NOPMTUDISC: u8 = 4;
pub const XFRM_STATE_WILDRECV: u8 = 8;
pub const XFRM_STATE_ICMP: u8 = 16;
pub const XFRM_STATE_AF_UNSPEC: u8 = 32;
pub const XFRM_STATE_ALIGN4: u8 = 64;
pub const XFRM_STATE_ESN: u8 = 128;
/// `XFRMA_SA_EXTRA_FLAGS` bits.
pub const XFRM_SA_XFLAG_DONT_ENCAP_DSCP: u32 = 1;
pub const XFRM_SA_XFLAG_OSEQ_MAY_WRAP: u32 = 2;
/// `xfrm_user_offload.flags`.
pub const XFRM_OFFLOAD_PACKET: u8 = 4;

/// `XFRM_AE_*` (aevent flags).
pub const XFRM_AE_RTHR: u32 = 1;
pub const XFRM_AE_RVAL: u32 = 2;
pub const XFRM_AE_LVAL: u32 = 4;
pub const XFRM_AE_ETHR: u32 = 8;
pub const XFRM_AE_CR: u32 = 16;
pub const XFRM_AE_CE: u32 = 32;
pub const XFRM_AE_CU: u32 = 64;

/// `XFRM_INF`: no byte / packet limit.
pub const XFRM_INF: u64 = u64::MAX;
/// `XFRM_MAX_DEPTH`: templates per policy, states per bundle.
pub const XFRM_MAX_DEPTH: usize = 6;
/// `XFRMA_REPLAY_ESN_MAX`: bits in the largest ESN window.
pub const XFRMA_REPLAY_ESN_MAX: u32 = 4096;

/// `XFRM_MSG_*`.
pub const XFRM_MSG_BASE: u16 = 0x10;
pub const XFRM_MSG_NEWSA: u16 = 0x10;
pub const XFRM_MSG_DELSA: u16 = 0x11;
pub const XFRM_MSG_GETSA: u16 = 0x12;
pub const XFRM_MSG_NEWPOLICY: u16 = 0x13;
pub const XFRM_MSG_DELPOLICY: u16 = 0x14;
pub const XFRM_MSG_GETPOLICY: u16 = 0x15;
pub const XFRM_MSG_ALLOCSPI: u16 = 0x16;
pub const XFRM_MSG_ACQUIRE: u16 = 0x17;
pub const XFRM_MSG_EXPIRE: u16 = 0x18;
pub const XFRM_MSG_UPDPOLICY: u16 = 0x19;
pub const XFRM_MSG_UPDSA: u16 = 0x1a;
pub const XFRM_MSG_POLEXPIRE: u16 = 0x1b;
pub const XFRM_MSG_FLUSHSA: u16 = 0x1c;
pub const XFRM_MSG_FLUSHPOLICY: u16 = 0x1d;
pub const XFRM_MSG_NEWAE: u16 = 0x1e;
pub const XFRM_MSG_GETAE: u16 = 0x1f;
pub const XFRM_MSG_REPORT: u16 = 0x20;
pub const XFRM_MSG_MIGRATE: u16 = 0x21;
pub const XFRM_MSG_NEWSADINFO: u16 = 0x22;
pub const XFRM_MSG_GETSADINFO: u16 = 0x23;
pub const XFRM_MSG_NEWSPDINFO: u16 = 0x24;
pub const XFRM_MSG_GETSPDINFO: u16 = 0x25;
pub const XFRM_MSG_MAPPING: u16 = 0x26;
pub const XFRM_MSG_SETDEFAULT: u16 = 0x27;
pub const XFRM_MSG_GETDEFAULT: u16 = 0x28;
pub const XFRM_MSG_MIGRATE_STATE: u16 = 0x29;
pub const XFRM_MSG_MAX: u16 = 0x29;

/// `enum xfrm_migrate_state_flags`.
pub const XFRM_MIGRATE_STATE_CLEAR_OFFLOAD: u32 = 1;
pub const XFRM_MIGRATE_STATE_UPDATE_H2H_SEL: u32 = 2;
pub const XFRM_MIGRATE_STATE_KNOWN_FLAGS: u32 =
    XFRM_MIGRATE_STATE_CLEAR_OFFLOAD | XFRM_MIGRATE_STATE_UPDATE_H2H_SEL;

/// `XFRMA_*` attributes.
pub const XFRMA_ALG_AUTH: u16 = 1;
pub const XFRMA_ALG_CRYPT: u16 = 2;
pub const XFRMA_ALG_COMP: u16 = 3;
pub const XFRMA_ENCAP: u16 = 4;
pub const XFRMA_TMPL: u16 = 5;
pub const XFRMA_SA: u16 = 6;
pub const XFRMA_POLICY: u16 = 7;
pub const XFRMA_SEC_CTX: u16 = 8;
pub const XFRMA_LTIME_VAL: u16 = 9;
pub const XFRMA_REPLAY_VAL: u16 = 10;
pub const XFRMA_REPLAY_THRESH: u16 = 11;
pub const XFRMA_ETIMER_THRESH: u16 = 12;
pub const XFRMA_SRCADDR: u16 = 13;
pub const XFRMA_COADDR: u16 = 14;
pub const XFRMA_LASTUSED: u16 = 15;
pub const XFRMA_POLICY_TYPE: u16 = 16;
pub const XFRMA_MIGRATE: u16 = 17;
pub const XFRMA_ALG_AEAD: u16 = 18;
pub const XFRMA_KMADDRESS: u16 = 19;
pub const XFRMA_ALG_AUTH_TRUNC: u16 = 20;
pub const XFRMA_MARK: u16 = 21;
pub const XFRMA_TFCPAD: u16 = 22;
pub const XFRMA_REPLAY_ESN_VAL: u16 = 23;
pub const XFRMA_SA_EXTRA_FLAGS: u16 = 24;
pub const XFRMA_PROTO: u16 = 25;
pub const XFRMA_ADDRESS_FILTER: u16 = 26;
pub const XFRMA_PAD: u16 = 27;
pub const XFRMA_OFFLOAD_DEV: u16 = 28;
pub const XFRMA_SET_MARK: u16 = 29;
pub const XFRMA_SET_MARK_MASK: u16 = 30;
pub const XFRMA_IF_ID: u16 = 31;
pub const XFRMA_MTIMER_THRESH: u16 = 32;
pub const XFRMA_SA_DIR: u16 = 33;
pub const XFRMA_NAT_KEEPALIVE_INTERVAL: u16 = 34;
pub const XFRMA_SA_PCPU: u16 = 35;
pub const XFRMA_IPTFS_DROP_TIME: u16 = 36;
pub const XFRMA_IPTFS_REORDER_WINDOW: u16 = 37;
pub const XFRMA_IPTFS_DONT_FRAG: u16 = 38;
pub const XFRMA_IPTFS_INIT_DELAY: u16 = 39;
pub const XFRMA_IPTFS_MAX_QSIZE: u16 = 40;
pub const XFRMA_IPTFS_PKT_SIZE: u16 = 41;
pub const XFRMA_MAX: u16 = 41;

/// `XFRMA_SAD_*` / `XFRMA_SPD_*` (GETSADINFO / GETSPDINFO replies).
pub const XFRMA_SAD_CNT: u16 = 1;
pub const XFRMA_SAD_HINFO: u16 = 2;
pub const XFRMA_SPD_INFO: u16 = 1;
pub const XFRMA_SPD_HINFO: u16 = 2;
pub const XFRMA_SPD_IPV4_HTHRESH: u16 = 3;
pub const XFRMA_SPD_IPV6_HTHRESH: u16 = 4;

/// `enum xfrm_nlgroups`.
pub const XFRMNLGRP_ACQUIRE: u32 = 1;
pub const XFRMNLGRP_EXPIRE: u32 = 2;
pub const XFRMNLGRP_SA: u32 = 3;
pub const XFRMNLGRP_POLICY: u32 = 4;
pub const XFRMNLGRP_AEVENTS: u32 = 5;
pub const XFRMNLGRP_REPORT: u32 = 6;
pub const XFRMNLGRP_MIGRATE: u32 = 7;
pub const XFRMNLGRP_MAPPING: u32 = 8;

/// `UDP_ENCAP_*` (`include/uapi/linux/udp.h`).
pub const UDP_ENCAP_ESPINUDP_NON_IKE: u16 = 1;
pub const UDP_ENCAP_ESPINUDP: u16 = 2;
pub const UDP_ENCAP_L2TPINUDP: u16 = 3;
pub const UDP_ENCAP_GTP0: u16 = 4;
pub const UDP_ENCAP_GTP1U: u16 = 5;
pub const UDP_ENCAP_RXRPC: u16 = 6;
/// `TCP_ENCAP_ESPINTCP` (`include/uapi/linux/udp.h`).
pub const TCP_ENCAP_ESPINTCP: u16 = 7;

/// Structure sizes (`sizeof`) on the 64-bit ABIs NARF runs.
pub const SELECTOR_LEN: usize = 56;
pub const ID_LEN: usize = 24;
pub const LIFETIME_CFG_LEN: usize = 64;
pub const LIFETIME_CUR_LEN: usize = 32;
pub const STATS_LEN: usize = 12;
pub const USERSA_INFO_LEN: usize = 224;
pub const USERSA_ID_LEN: usize = 24;
pub const AEVENT_ID_LEN: usize = 48;
pub const USERSPI_INFO_LEN: usize = 232;
pub const USERPOLICY_INFO_LEN: usize = 168;
pub const USERPOLICY_ID_LEN: usize = 64;
pub const USER_TMPL_LEN: usize = 64;
pub const ENCAP_TMPL_LEN: usize = 24;
pub const USER_ACQUIRE_LEN: usize = 280;
pub const USER_EXPIRE_LEN: usize = 232;
pub const USER_POLEXPIRE_LEN: usize = 176;
pub const USERSA_FLUSH_LEN: usize = 1;
pub const USER_REPORT_LEN: usize = 64;
pub const USER_MAPPING_LEN: usize = 64;
pub const MARK_LEN: usize = 8;
pub const REPLAY_STATE_LEN: usize = 12;
pub const REPLAY_STATE_ESN_LEN: usize = 24;
pub const ALGO_LEN: usize = 68;
pub const ALGO_AUTH_LEN: usize = 72;
pub const ALGO_AEAD_LEN: usize = 72;
pub const USERPOLICY_TYPE_LEN: usize = 6;
pub const USER_MIGRATE_LEN: usize = 76;
pub const USER_KMADDRESS_LEN: usize = 40;
pub const USER_MIGRATE_STATE_LEN: usize = 132;
pub const USERPOLICY_DEFAULT_LEN: usize = 3;
pub const ADDRESS_FILTER_LEN: usize = 36;
pub const USER_OFFLOAD_LEN: usize = 8;
pub const SPDINFO_LEN: usize = 24;

/// `xfrm_address_t`: IPv4 in the first four bytes.
pub type XAddr = [u8; 16];

pub(crate) fn rd_u16(b: &[u8], off: usize) -> u16 {
    u16::from_ne_bytes([b[off], b[off + 1]])
}
pub(crate) fn rd_u32(b: &[u8], off: usize) -> u32 {
    u32::from_ne_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}
pub(crate) fn rd_u64(b: &[u8], off: usize) -> u64 {
    let mut a = [0u8; 8];
    a.copy_from_slice(&b[off..off + 8]);
    u64::from_ne_bytes(a)
}
pub(crate) fn rd_be16(b: &[u8], off: usize) -> u16 {
    u16::from_be_bytes([b[off], b[off + 1]])
}
pub(crate) fn rd_be32(b: &[u8], off: usize) -> u32 {
    u32::from_be_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}
pub(crate) fn rd_addr(b: &[u8], off: usize) -> XAddr {
    let mut a = [0u8; 16];
    a.copy_from_slice(&b[off..off + 16]);
    a
}
pub(crate) fn wr_u16(b: &mut [u8], off: usize, v: u16) {
    b[off..off + 2].copy_from_slice(&v.to_ne_bytes());
}
pub(crate) fn wr_u32(b: &mut [u8], off: usize, v: u32) {
    b[off..off + 4].copy_from_slice(&v.to_ne_bytes());
}
pub(crate) fn wr_u64(b: &mut [u8], off: usize, v: u64) {
    b[off..off + 8].copy_from_slice(&v.to_ne_bytes());
}
pub(crate) fn wr_be16(b: &mut [u8], off: usize, v: u16) {
    b[off..off + 2].copy_from_slice(&v.to_be_bytes());
}
pub(crate) fn wr_be32(b: &mut [u8], off: usize, v: u32) {
    b[off..off + 4].copy_from_slice(&v.to_be_bytes());
}

/// `struct xfrm_selector`. Ports are host order here.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct Selector {
    pub daddr: XAddr,
    pub saddr: XAddr,
    pub dport: u16,
    pub dport_mask: u16,
    pub sport: u16,
    pub sport_mask: u16,
    pub family: u16,
    pub prefixlen_d: u8,
    pub prefixlen_s: u8,
    pub proto: u8,
    pub ifindex: i32,
    pub user: u32,
}

impl Selector {
    pub fn parse(b: &[u8]) -> Self {
        Self {
            daddr: rd_addr(b, 0),
            saddr: rd_addr(b, 16),
            dport: rd_be16(b, 32),
            dport_mask: rd_be16(b, 34),
            sport: rd_be16(b, 36),
            sport_mask: rd_be16(b, 38),
            family: rd_u16(b, 40),
            prefixlen_d: b[42],
            prefixlen_s: b[43],
            proto: b[44],
            ifindex: rd_u32(b, 48) as i32,
            user: rd_u32(b, 52),
        }
    }
    pub fn write(&self, b: &mut [u8]) {
        b[..SELECTOR_LEN].fill(0);
        b[0..16].copy_from_slice(&self.daddr);
        b[16..32].copy_from_slice(&self.saddr);
        wr_be16(b, 32, self.dport);
        wr_be16(b, 34, self.dport_mask);
        wr_be16(b, 36, self.sport);
        wr_be16(b, 38, self.sport_mask);
        wr_u16(b, 40, self.family);
        b[42] = self.prefixlen_d;
        b[43] = self.prefixlen_s;
        b[44] = self.proto;
        wr_u32(b, 48, self.ifindex as u32);
        wr_u32(b, 52, self.user);
    }
}

/// `struct xfrm_id`. The SPI is host order here.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct XfrmId {
    pub daddr: XAddr,
    pub spi: u32,
    pub proto: u8,
}

impl XfrmId {
    pub fn parse(b: &[u8]) -> Self {
        Self {
            daddr: rd_addr(b, 0),
            spi: rd_be32(b, 16),
            proto: b[20],
        }
    }
    pub fn write(&self, b: &mut [u8]) {
        b[..ID_LEN].fill(0);
        b[0..16].copy_from_slice(&self.daddr);
        wr_be32(b, 16, self.spi);
        b[20] = self.proto;
    }
}

/// `struct xfrm_lifetime_cfg`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct LifetimeCfg {
    pub soft_byte_limit: u64,
    pub hard_byte_limit: u64,
    pub soft_packet_limit: u64,
    pub hard_packet_limit: u64,
    pub soft_add_expires_seconds: u64,
    pub hard_add_expires_seconds: u64,
    pub soft_use_expires_seconds: u64,
    pub hard_use_expires_seconds: u64,
}

impl Default for LifetimeCfg {
    /// `xfrm_state_alloc` / `xfrm_policy_alloc`: no limits.
    fn default() -> Self {
        Self {
            soft_byte_limit: XFRM_INF,
            hard_byte_limit: XFRM_INF,
            soft_packet_limit: XFRM_INF,
            hard_packet_limit: XFRM_INF,
            soft_add_expires_seconds: 0,
            hard_add_expires_seconds: 0,
            soft_use_expires_seconds: 0,
            hard_use_expires_seconds: 0,
        }
    }
}

impl LifetimeCfg {
    pub fn parse(b: &[u8]) -> Self {
        Self {
            soft_byte_limit: rd_u64(b, 0),
            hard_byte_limit: rd_u64(b, 8),
            soft_packet_limit: rd_u64(b, 16),
            hard_packet_limit: rd_u64(b, 24),
            soft_add_expires_seconds: rd_u64(b, 32),
            hard_add_expires_seconds: rd_u64(b, 40),
            soft_use_expires_seconds: rd_u64(b, 48),
            hard_use_expires_seconds: rd_u64(b, 56),
        }
    }
    pub fn write(&self, b: &mut [u8]) {
        wr_u64(b, 0, self.soft_byte_limit);
        wr_u64(b, 8, self.hard_byte_limit);
        wr_u64(b, 16, self.soft_packet_limit);
        wr_u64(b, 24, self.hard_packet_limit);
        wr_u64(b, 32, self.soft_add_expires_seconds);
        wr_u64(b, 40, self.hard_add_expires_seconds);
        wr_u64(b, 48, self.soft_use_expires_seconds);
        wr_u64(b, 56, self.hard_use_expires_seconds);
    }
    /// Whether any time limit is set (the state or policy needs its timer).
    pub fn has_time(&self) -> bool {
        self.soft_add_expires_seconds != 0
            || self.hard_add_expires_seconds != 0
            || self.soft_use_expires_seconds != 0
            || self.hard_use_expires_seconds != 0
    }
}

/// `struct xfrm_lifetime_cur`.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct LifetimeCur {
    pub bytes: u64,
    pub packets: u64,
    pub add_time: u64,
    pub use_time: u64,
}

impl LifetimeCur {
    pub fn parse(b: &[u8]) -> Self {
        Self {
            bytes: rd_u64(b, 0),
            packets: rd_u64(b, 8),
            add_time: rd_u64(b, 16),
            use_time: rd_u64(b, 24),
        }
    }
    pub fn write(&self, b: &mut [u8]) {
        wr_u64(b, 0, self.bytes);
        wr_u64(b, 8, self.packets);
        wr_u64(b, 16, self.add_time);
        wr_u64(b, 24, self.use_time);
    }
}

/// `struct xfrm_stats`.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    pub replay_window: u32,
    pub replay: u32,
    pub integrity_failed: u32,
}

/// `struct xfrm_usersa_info`.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct UsersaInfo {
    pub sel: Selector,
    pub id: XfrmId,
    pub saddr: XAddr,
    pub lft: LifetimeCfg,
    pub curlft: LifetimeCur,
    pub stats: Stats,
    pub seq: u32,
    pub reqid: u32,
    pub family: u16,
    pub mode: u8,
    pub replay_window: u8,
    pub flags: u8,
}

impl UsersaInfo {
    pub fn parse(b: &[u8]) -> Self {
        Self {
            sel: Selector::parse(&b[0..56]),
            id: XfrmId::parse(&b[56..80]),
            saddr: rd_addr(b, 80),
            lft: LifetimeCfg::parse(&b[96..160]),
            curlft: LifetimeCur::parse(&b[160..192]),
            stats: Stats {
                replay_window: rd_u32(b, 192),
                replay: rd_u32(b, 196),
                integrity_failed: rd_u32(b, 200),
            },
            seq: rd_u32(b, 204),
            reqid: rd_u32(b, 208),
            family: rd_u16(b, 212),
            mode: b[214],
            replay_window: b[215],
            flags: b[216],
        }
    }
    pub fn write(&self, b: &mut [u8]) {
        b[..USERSA_INFO_LEN].fill(0);
        self.sel.write(&mut b[0..56]);
        self.id.write(&mut b[56..80]);
        b[80..96].copy_from_slice(&self.saddr);
        self.lft.write(&mut b[96..160]);
        self.curlft.write(&mut b[160..192]);
        wr_u32(b, 192, self.stats.replay_window);
        wr_u32(b, 196, self.stats.replay);
        wr_u32(b, 200, self.stats.integrity_failed);
        wr_u32(b, 204, self.seq);
        wr_u32(b, 208, self.reqid);
        wr_u16(b, 212, self.family);
        b[214] = self.mode;
        b[215] = self.replay_window;
        b[216] = self.flags;
    }
    pub fn to_vec(&self) -> Vec<u8> {
        let mut v = alloc::vec![0u8; USERSA_INFO_LEN];
        self.write(&mut v);
        v
    }
}

/// `struct xfrm_usersa_id`.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct UsersaId {
    pub daddr: XAddr,
    pub spi: u32,
    pub family: u16,
    pub proto: u8,
}

impl UsersaId {
    pub fn parse(b: &[u8]) -> Self {
        Self {
            daddr: rd_addr(b, 0),
            spi: rd_be32(b, 16),
            family: rd_u16(b, 20),
            proto: b[22],
        }
    }
    pub fn write(&self, b: &mut [u8]) {
        b[..USERSA_ID_LEN].fill(0);
        b[0..16].copy_from_slice(&self.daddr);
        wr_be32(b, 16, self.spi);
        wr_u16(b, 20, self.family);
        b[22] = self.proto;
    }
}

/// `struct xfrm_userpolicy_info`.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct UserpolicyInfo {
    pub sel: Selector,
    pub lft: LifetimeCfg,
    pub curlft: LifetimeCur,
    pub priority: u32,
    pub index: u32,
    pub dir: u8,
    pub action: u8,
    pub flags: u8,
    pub share: u8,
}

impl UserpolicyInfo {
    pub fn parse(b: &[u8]) -> Self {
        Self {
            sel: Selector::parse(&b[0..56]),
            lft: LifetimeCfg::parse(&b[56..120]),
            curlft: LifetimeCur::parse(&b[120..152]),
            priority: rd_u32(b, 152),
            index: rd_u32(b, 156),
            dir: b[160],
            action: b[161],
            flags: b[162],
            share: b[163],
        }
    }
    pub fn write(&self, b: &mut [u8]) {
        b[..USERPOLICY_INFO_LEN].fill(0);
        self.sel.write(&mut b[0..56]);
        self.lft.write(&mut b[56..120]);
        self.curlft.write(&mut b[120..152]);
        wr_u32(b, 152, self.priority);
        wr_u32(b, 156, self.index);
        b[160] = self.dir;
        b[161] = self.action;
        b[162] = self.flags;
        b[163] = self.share;
    }
}

/// `struct xfrm_userpolicy_id`.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct UserpolicyId {
    pub sel: Selector,
    pub index: u32,
    pub dir: u8,
}

impl UserpolicyId {
    pub fn parse(b: &[u8]) -> Self {
        Self {
            sel: Selector::parse(&b[0..56]),
            index: rd_u32(b, 56),
            dir: b[60],
        }
    }
    pub fn write(&self, b: &mut [u8]) {
        b[..USERPOLICY_ID_LEN].fill(0);
        self.sel.write(&mut b[0..56]);
        wr_u32(b, 56, self.index);
        b[60] = self.dir;
    }
}

/// `struct xfrm_user_tmpl`.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct UserTmpl {
    pub id: XfrmId,
    pub family: u16,
    pub saddr: XAddr,
    pub reqid: u32,
    pub mode: u8,
    pub share: u8,
    pub optional: u8,
    pub aalgos: u32,
    pub ealgos: u32,
    pub calgos: u32,
}

impl UserTmpl {
    pub fn parse(b: &[u8]) -> Self {
        Self {
            id: XfrmId::parse(&b[0..24]),
            family: rd_u16(b, 24),
            saddr: rd_addr(b, 28),
            reqid: rd_u32(b, 44),
            mode: b[48],
            share: b[49],
            optional: b[50],
            aalgos: rd_u32(b, 52),
            ealgos: rd_u32(b, 56),
            calgos: rd_u32(b, 60),
        }
    }
    pub fn write(&self, b: &mut [u8]) {
        b[..USER_TMPL_LEN].fill(0);
        self.id.write(&mut b[0..24]);
        wr_u16(b, 24, self.family);
        b[28..44].copy_from_slice(&self.saddr);
        wr_u32(b, 44, self.reqid);
        b[48] = self.mode;
        b[49] = self.share;
        b[50] = self.optional;
        wr_u32(b, 52, self.aalgos);
        wr_u32(b, 56, self.ealgos);
        wr_u32(b, 60, self.calgos);
    }
}

/// `struct xfrm_encap_tmpl`. Ports host order here.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct EncapTmpl {
    pub encap_type: u16,
    pub sport: u16,
    pub dport: u16,
    pub oa: XAddr,
}

impl EncapTmpl {
    pub fn parse(b: &[u8]) -> Self {
        Self {
            encap_type: rd_u16(b, 0),
            sport: rd_be16(b, 2),
            dport: rd_be16(b, 4),
            oa: rd_addr(b, 8),
        }
    }
    pub fn write(&self, b: &mut [u8]) {
        b[..ENCAP_TMPL_LEN].fill(0);
        wr_u16(b, 0, self.encap_type);
        wr_be16(b, 2, self.sport);
        wr_be16(b, 4, self.dport);
        b[8..24].copy_from_slice(&self.oa);
    }
}

/// `struct xfrm_user_migrate`: one SA endpoint change of
/// `XFRM_MSG_MIGRATE` (`XFRMA_MIGRATE`).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct UserMigrate {
    pub old_daddr: XAddr,
    pub old_saddr: XAddr,
    pub new_daddr: XAddr,
    pub new_saddr: XAddr,
    pub proto: u8,
    pub mode: u8,
    pub reqid: u32,
    pub old_family: u16,
    pub new_family: u16,
}

impl UserMigrate {
    pub fn parse(b: &[u8]) -> Self {
        Self {
            old_daddr: rd_addr(b, 0),
            old_saddr: rd_addr(b, 16),
            new_daddr: rd_addr(b, 32),
            new_saddr: rd_addr(b, 48),
            proto: b[64],
            mode: b[65],
            reqid: rd_u32(b, 68),
            old_family: rd_u16(b, 72),
            new_family: rd_u16(b, 74),
        }
    }
    pub fn write(&self, b: &mut [u8]) {
        b[..USER_MIGRATE_LEN].fill(0);
        b[0..16].copy_from_slice(&self.old_daddr);
        b[16..32].copy_from_slice(&self.old_saddr);
        b[32..48].copy_from_slice(&self.new_daddr);
        b[48..64].copy_from_slice(&self.new_saddr);
        b[64] = self.proto;
        b[65] = self.mode;
        wr_u32(b, 68, self.reqid);
        wr_u16(b, 72, self.old_family);
        wr_u16(b, 74, self.new_family);
    }
}

/// `struct xfrm_user_kmaddress` (`XFRMA_KMADDRESS`): the key managers'
/// own addresses, which a MIGRATE moves too.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct UserKmaddress {
    pub local: XAddr,
    pub remote: XAddr,
    pub reserved: u32,
    pub family: u16,
}

impl UserKmaddress {
    pub fn parse(b: &[u8]) -> Self {
        Self {
            local: rd_addr(b, 0),
            remote: rd_addr(b, 16),
            reserved: rd_u32(b, 32),
            family: rd_u16(b, 36),
        }
    }
    pub fn write(&self, b: &mut [u8]) {
        b[..USER_KMADDRESS_LEN].fill(0);
        b[0..16].copy_from_slice(&self.local);
        b[16..32].copy_from_slice(&self.remote);
        wr_u32(b, 32, self.reserved);
        wr_u16(b, 36, self.family);
    }
}

/// `struct xfrm_user_migrate_state`: `XFRM_MSG_MIGRATE_STATE`, one SA
/// by its triple.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct UserMigrateState {
    pub id: UsersaId,
    pub new_daddr: XAddr,
    pub new_saddr: XAddr,
    /// As sent: not masked.
    pub old_mark: Mark,
    pub new_sel: Selector,
    pub new_reqid: u32,
    pub flags: u32,
    pub new_family: u16,
    pub reserved: u16,
}

impl UserMigrateState {
    pub fn parse(b: &[u8]) -> Self {
        Self {
            id: UsersaId::parse(&b[0..USERSA_ID_LEN]),
            new_daddr: rd_addr(b, 24),
            new_saddr: rd_addr(b, 40),
            old_mark: Mark {
                v: rd_u32(b, 56),
                m: rd_u32(b, 60),
            },
            new_sel: Selector::parse(&b[64..120]),
            new_reqid: rd_u32(b, 120),
            flags: rd_u32(b, 124),
            new_family: rd_u16(b, 128),
            reserved: rd_u16(b, 130),
        }
    }
    pub fn write(&self, b: &mut [u8]) {
        b[..USER_MIGRATE_STATE_LEN].fill(0);
        self.id.write(&mut b[0..USERSA_ID_LEN]);
        b[24..40].copy_from_slice(&self.new_daddr);
        b[40..56].copy_from_slice(&self.new_saddr);
        wr_u32(b, 56, self.old_mark.v);
        wr_u32(b, 60, self.old_mark.m);
        self.new_sel.write(&mut b[64..120]);
        wr_u32(b, 120, self.new_reqid);
        wr_u32(b, 124, self.flags);
        wr_u16(b, 128, self.new_family);
        wr_u16(b, 130, self.reserved);
    }
}

/// `struct xfrm_mark`.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct Mark {
    pub v: u32,
    pub m: u32,
}

impl Mark {
    /// `xfrm_mark_get`: the attribute's value and mask (`v &= m`).
    pub fn parse(b: &[u8]) -> Self {
        let v = rd_u32(b, 0);
        let m = rd_u32(b, 4);
        Self { v: v & m, m }
    }
    /// `(mark & m) == v`.
    pub fn matches(&self, mark: u32) -> bool {
        mark & self.m == self.v
    }
    pub fn is_zero(&self) -> bool {
        self.v == 0 && self.m == 0
    }
}

/// `struct xfrm_replay_state`.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct ReplayState {
    pub oseq: u32,
    pub seq: u32,
    pub bitmap: u32,
}

impl ReplayState {
    pub fn parse(b: &[u8]) -> Self {
        Self {
            oseq: rd_u32(b, 0),
            seq: rd_u32(b, 4),
            bitmap: rd_u32(b, 8),
        }
    }
    pub fn to_vec(&self) -> Vec<u8> {
        let mut v = alloc::vec![0u8; REPLAY_STATE_LEN];
        wr_u32(&mut v, 0, self.oseq);
        wr_u32(&mut v, 4, self.seq);
        wr_u32(&mut v, 8, self.bitmap);
        v
    }
}

/// `struct xfrm_replay_state_esn` with its bitmap.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReplayStateEsn {
    pub bmp_len: u32,
    pub oseq: u32,
    pub seq: u32,
    pub oseq_hi: u32,
    pub seq_hi: u32,
    pub replay_window: u32,
    pub bmp: Vec<u32>,
}

impl ReplayStateEsn {
    /// The header; the bitmap is read when the attribute carries it
    /// (`xfrm_replay_state_esn_len`), and is zero otherwise.
    pub fn parse(b: &[u8]) -> Self {
        let bmp_len = rd_u32(b, 0);
        let mut bmp = alloc::vec![0u32; bmp_len as usize];
        if b.len() >= REPLAY_STATE_ESN_LEN + 4 * bmp_len as usize {
            for (i, w) in bmp.iter_mut().enumerate() {
                *w = rd_u32(b, REPLAY_STATE_ESN_LEN + 4 * i);
            }
        }
        Self {
            bmp_len,
            oseq: rd_u32(b, 4),
            seq: rd_u32(b, 8),
            oseq_hi: rd_u32(b, 12),
            seq_hi: rd_u32(b, 16),
            replay_window: rd_u32(b, 20),
            bmp,
        }
    }
    pub fn to_vec(&self) -> Vec<u8> {
        let mut v = alloc::vec![0u8; REPLAY_STATE_ESN_LEN + 4 * self.bmp.len()];
        wr_u32(&mut v, 0, self.bmp_len);
        wr_u32(&mut v, 4, self.oseq);
        wr_u32(&mut v, 8, self.seq);
        wr_u32(&mut v, 12, self.oseq_hi);
        wr_u32(&mut v, 16, self.seq_hi);
        wr_u32(&mut v, 20, self.replay_window);
        for (i, w) in self.bmp.iter().enumerate() {
            wr_u32(&mut v, REPLAY_STATE_ESN_LEN + 4 * i, *w);
        }
        v
    }
}

/// The name in a `struct xfrm_algo*` (`alg_name[64]`, NUL-terminated by
/// `verify_one_alg`).
pub fn alg_name(b: &[u8]) -> alloc::string::String {
    let raw = &b[..64.min(b.len())];
    let end = raw
        .iter()
        .position(|&c| c == 0)
        .unwrap_or(63.min(raw.len()));
    alloc::string::String::from_utf8_lossy(&raw[..end]).into_owned()
}

/// Write `name` into a 64-byte `alg_name`.
pub fn put_alg_name(b: &mut [u8], name: &str) {
    b[..64].fill(0);
    let n = name.len().min(63);
    b[..n].copy_from_slice(&name.as_bytes()[..n]);
}

/// Bytes of a key `bits` long (`(alg_key_len + 7) / 8`).
pub fn key_bytes(bits: u32) -> usize {
    (bits as usize).div_ceil(8)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn usersa_info_round_trip() {
        let mut info = UsersaInfo::default();
        info.sel.family = AF_INET;
        info.sel.dport = 4500;
        info.sel.dport_mask = 0xffff;
        info.id.spi = 0x1234_5678;
        info.id.proto = IPPROTO_ESP;
        info.reqid = 7;
        info.family = AF_INET;
        info.mode = XFRM_MODE_TUNNEL;
        info.replay_window = 32;
        info.flags = XFRM_STATE_ESN;
        let v = info.to_vec();
        assert_eq!(v.len(), USERSA_INFO_LEN);
        // __be32 spi at 56 + 16.
        assert_eq!(&v[72..76], &[0x12, 0x34, 0x56, 0x78]);
        // __be16 dport at 32.
        assert_eq!(&v[32..34], &4500u16.to_be_bytes());
        assert_eq!(UsersaInfo::parse(&v), info);
    }

    #[test]
    fn tmpl_and_policy_layout() {
        let t = UserTmpl {
            family: AF_INET6,
            reqid: 9,
            mode: XFRM_MODE_TUNNEL,
            aalgos: !0,
            ..Default::default()
        };
        let mut b = [0u8; USER_TMPL_LEN];
        t.write(&mut b);
        assert_eq!(rd_u16(&b, 24), AF_INET6);
        assert_eq!(rd_u32(&b, 44), 9);
        assert_eq!(UserTmpl::parse(&b), t);
        let p = UserpolicyInfo {
            priority: 0x100,
            index: 0x11,
            dir: XFRM_POLICY_OUT,
            ..Default::default()
        };
        let mut b = [0u8; USERPOLICY_INFO_LEN];
        p.write(&mut b);
        assert_eq!(b[160], XFRM_POLICY_OUT);
        assert_eq!(UserpolicyInfo::parse(&b), p);
    }
}
