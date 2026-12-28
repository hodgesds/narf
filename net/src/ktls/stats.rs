// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright (C) 2019 Netronome Systems, Inc.
// Linux sources for portions of this file:
// - net/tls/tls_proc.c (GPL-2.0-only OR BSD-2-Clause)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/net/tls/tls_proc.c
//   Original authors: Netronome Systems
//   tls_mib_list counter names and the tls_statistics_seq_show line format.
// - include/uapi/linux/snmp.h (GPL-2.0 WITH Linux-syscall-note)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/include/uapi/linux/snmp.h
//   Original authors: Hideaki YOSHIFUJI
//   LINUX_MIB_TLS* counter order.
// tls_proc.c is dual-licensed; this file takes its GPL-2.0 option.
// Modified for NARF (Rust rewrite). 2026-12-15.
// Linux kernel credits: see LICENSES.md.

//! `/proc/net/tls_stat`: the per-network-namespace kTLS MIB
//! (`net->mib.tls_statistics`), printed as `tls_statistics_seq_show`
//! does — one `%-32s\t%lu` line per counter, in `tls_mib_list` order.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use narf_lib::sync::SharedRegistryLock;

/// A `LINUX_MIB_TLS*` counter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(usize)]
pub enum Stat {
    /// `TlsCurrTxSw`: sockets with software TX now.
    CurrTxSw,
    /// `TlsCurrRxSw`: sockets with software RX now.
    CurrRxSw,
    /// `TlsCurrTxDevice`: sockets with device TX offload now.
    CurrTxDevice,
    /// `TlsCurrRxDevice`: sockets with device RX offload now.
    CurrRxDevice,
    /// `TlsTxSw`: software TX configurations.
    TxSw,
    /// `TlsRxSw`: software RX configurations.
    RxSw,
    /// `TlsTxDevice`: device TX configurations.
    TxDevice,
    /// `TlsRxDevice`: device RX configurations.
    RxDevice,
    /// `TlsDecryptError`: records that failed to decrypt.
    DecryptError,
    /// `TlsRxDeviceResync`: device RX resynchronisations.
    RxDeviceResync,
    /// `TlsDecryptRetry`: TLS 1.3 no-pad optimistic decrypts retried.
    DecryptRetry,
    /// `TlsRxNoPadViolation`: padded records under `TLS_RX_EXPECT_NO_PAD`.
    RxNoPadViolation,
    /// `TlsRxRekeyOk`: RX rekeys.
    RxRekeyOk,
    /// `TlsRxRekeyError`: failed RX rekeys.
    RxRekeyError,
    /// `TlsTxRekeyOk`: TX rekeys.
    TxRekeyOk,
    /// `TlsTxRekeyError`: failed TX rekeys.
    TxRekeyError,
    /// `TlsRxRekeyReceived`: KeyUpdate handshake messages received.
    RxRekeyReceived,
}

/// `tls_mib_list` names, indexed by [`Stat`].
pub const NAMES: [&str; 17] = [
    "TlsCurrTxSw",
    "TlsCurrRxSw",
    "TlsCurrTxDevice",
    "TlsCurrRxDevice",
    "TlsTxSw",
    "TlsRxSw",
    "TlsTxDevice",
    "TlsRxDevice",
    "TlsDecryptError",
    "TlsRxDeviceResync",
    "TlsDecryptRetry",
    "TlsRxNoPadViolation",
    "TlsRxRekeyOk",
    "TlsRxRekeyError",
    "TlsTxRekeyOk",
    "TlsTxRekeyError",
    "TlsRxRekeyReceived",
];

static MIB: SharedRegistryLock<BTreeMap<u64, [u64; 17]>> = SharedRegistryLock::new(BTreeMap::new());

/// `TLS_INC_STATS` in network namespace `ns`.
pub fn inc(ns: u64, stat: Stat) {
    let mut mib = MIB.lock();
    let row = mib.entry(ns).or_insert([0; 17]);
    row[stat as usize] = row[stat as usize].wrapping_add(1);
}

/// `TLS_DEC_STATS` (the `TlsCurr*` gauges).
pub fn dec(ns: u64, stat: Stat) {
    let mut mib = MIB.lock();
    let row = mib.entry(ns).or_insert([0; 17]);
    row[stat as usize] = row[stat as usize].wrapping_sub(1);
}

/// One counter's value in `ns`.
pub fn get(ns: u64, stat: Stat) -> u64 {
    MIB.lock().get(&ns).map_or(0, |row| row[stat as usize])
}

/// `tls_statistics_seq_show` for namespace `ns`.
pub fn render(ns: u64) -> Vec<u8> {
    use core::fmt::Write as _;
    let row = MIB.lock().get(&ns).copied().unwrap_or([0; 17]);
    let mut s = alloc::string::String::new();
    for (name, v) in NAMES.iter().zip(row) {
        let _ = writeln!(s, "{name:<32}\t{v}");
    }
    s.into_bytes()
}
