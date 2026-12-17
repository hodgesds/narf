// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright (c) 2016-2017, Mellanox Technologies. All rights reserved.
// Copyright (c) 2016-2017, Dave Watson <davejwatson@fb.com>. All rights reserved.
// Linux sources for portions of this file:
// - net/tls/tls_main.c (GPL-2.0 OR Linux-OpenIB)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/net/tls/tls_main.c
//   Original authors: Mellanox Technologies, Dave Watson
//   tls_get_info attribute order and conditions, tls_user_config.
// - net/ipv4/tcp_diag.c (GPL-2.0-or-later)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/net/ipv4/tcp_diag.c
//   Original authors: Alexey Kuznetsov
//   tcp_diag_put_ulp nesting.
// - include/uapi/linux/tls.h, include/uapi/linux/inet_diag.h
//   ((GPL-2.0 WITH Linux-syscall-note) OR Linux-OpenIB; GPL-2.0 WITH Linux-syscall-note)
//   TLS_INFO_*, TLS_CONF_*, INET_DIAG_ULP_INFO and INET_ULP_INFO_* numbers.
// tls_main.c is dual-licensed; this file takes its GPL-2.0 option.
// Modified for NARF (Rust rewrite). Attribution updated 2026-12-16.
// Linux kernel credits: see LICENSES.md.

//! `TLS_INFO`: what `tls_get_info` reports about a TLS socket inside the
//! `INET_DIAG_ULP_INFO` attribute of a `sock_diag` dump (`ss -i` shows it
//! as `tls(version=…,cipher=…,txconf=…,rxconf=…)`): the version and cipher,
//! each direction's configuration (`TLS_CONF_BASE` / `SW` / `HW`), the
//! zero-copy and no-padding flags and the record size limit. Linux has no
//! `getsockopt` for the configurations; this is where an offloaded
//! direction (`TLS_CONF_HW`) becomes visible.

use alloc::vec::Vec;

/// `TLS_CONF_BASE`: no keys for this direction.
pub const TLS_CONF_BASE: u16 = 1;
/// `TLS_CONF_SW`: the kernel's software record layer.
pub const TLS_CONF_SW: u16 = 2;
/// `TLS_CONF_HW`: a NIC encrypts / decrypts the records.
pub const TLS_CONF_HW: u16 = 3;
/// `TLS_CONF_HW_RECORD`: TOE record offload; unused since Linux removed
/// `tls_toe.c` (never reported).
pub const TLS_CONF_HW_RECORD: u16 = 4;

/// `TLS_INFO_VERSION`.
pub const TLS_INFO_VERSION: u16 = 1;
/// `TLS_INFO_CIPHER`.
pub const TLS_INFO_CIPHER: u16 = 2;
/// `TLS_INFO_TXCONF`.
pub const TLS_INFO_TXCONF: u16 = 3;
/// `TLS_INFO_RXCONF`.
pub const TLS_INFO_RXCONF: u16 = 4;
/// `TLS_INFO_ZC_RO_TX`.
pub const TLS_INFO_ZC_RO_TX: u16 = 5;
/// `TLS_INFO_RX_NO_PAD`.
pub const TLS_INFO_RX_NO_PAD: u16 = 6;
/// `TLS_INFO_TX_MAX_PAYLOAD_LEN`.
pub const TLS_INFO_TX_MAX_PAYLOAD_LEN: u16 = 7;

/// `INET_DIAG_ULP_INFO` (`enum` in `inet_diag.h`).
pub const INET_DIAG_ULP_INFO: u16 = 19;
/// `INET_ULP_INFO_NAME`.
pub const INET_ULP_INFO_NAME: u16 = 1;
/// `INET_ULP_INFO_TLS`.
pub const INET_ULP_INFO_TLS: u16 = 2;

/// A TLS socket's state as `tls_get_info` reads it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TlsInfo {
    /// `prot_info.version`; 0 before either direction has keys.
    pub version: u16,
    /// `prot_info.cipher_type`; 0 before either direction has keys.
    pub cipher: u16,
    /// `tls_user_config(ctx, true)`.
    pub tx_conf: u16,
    /// `tls_user_config(ctx, false)`.
    pub rx_conf: u16,
    /// `TLS_TX_ZEROCOPY_RO` is set (reported only with `TLS_CONF_HW` TX).
    pub zerocopy_sendfile: bool,
    /// `TLS_RX_EXPECT_NO_PAD` is set.
    pub rx_no_pad: bool,
    /// `TLS_TX_MAX_PAYLOAD_LEN`.
    pub tx_max_payload_len: u16,
}

fn put(out: &mut Vec<u8>, kind: u16, data: &[u8]) {
    let len = 4 + data.len();
    out.extend_from_slice(&(len as u16).to_ne_bytes());
    out.extend_from_slice(&kind.to_ne_bytes());
    out.extend_from_slice(data);
    out.resize(out.len().next_multiple_of(4), 0);
}

fn nest(out: &mut Vec<u8>, kind: u16, body: &[u8]) {
    // `nla_nest_start_noflag`: no NLA_F_NESTED; the length covers the
    // aligned children.
    put(out, kind, body);
}

/// `tls_get_info`: the `INET_ULP_INFO_TLS` nest.
pub fn tls_get_info(info: &TlsInfo) -> Vec<u8> {
    let mut body = Vec::new();
    if info.version != 0 {
        put(&mut body, TLS_INFO_VERSION, &info.version.to_ne_bytes());
    }
    if info.cipher != 0 {
        put(&mut body, TLS_INFO_CIPHER, &info.cipher.to_ne_bytes());
    }
    put(&mut body, TLS_INFO_TXCONF, &info.tx_conf.to_ne_bytes());
    put(&mut body, TLS_INFO_RXCONF, &info.rx_conf.to_ne_bytes());
    if info.tx_conf == TLS_CONF_HW && info.zerocopy_sendfile {
        put(&mut body, TLS_INFO_ZC_RO_TX, &[]);
    }
    if info.rx_no_pad {
        put(&mut body, TLS_INFO_RX_NO_PAD, &[]);
    }
    put(
        &mut body,
        TLS_INFO_TX_MAX_PAYLOAD_LEN,
        &info.tx_max_payload_len.to_ne_bytes(),
    );
    let mut out = Vec::new();
    nest(&mut out, INET_ULP_INFO_TLS, &body);
    out
}

/// `tcp_diag_put_ulp` for the `tls` ULP: the whole `INET_DIAG_ULP_INFO`
/// attribute (name, then [`tls_get_info`]).
pub fn ulp_info_attr(info: &TlsInfo) -> Vec<u8> {
    let mut body = Vec::new();
    put(&mut body, INET_ULP_INFO_NAME, b"tls\0");
    body.extend_from_slice(&tls_get_info(info));
    let mut out = Vec::new();
    nest(&mut out, INET_DIAG_ULP_INFO, &body);
    out
}
