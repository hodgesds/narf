// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): crypto/af_alg.c,
// Documentation/admin-guide/sysctl/crypto.rst.
// Linux kernel credits: see LICENSES.md.

//! `/proc/sys/crypto/*` — crypto sysctl keys.
//!
//! `af_alg_restrict` limits what `AF_ALG` sockets may reach, with Linux's
//! three levels and default:
//!
//! - `0`: any algorithm the crypto API has;
//! - `1` (default): only the algorithms on each socket type's allowlist,
//!   most of them only for callers holding `CAP_NET_ADMIN` or
//!   `CAP_SYS_ADMIN`; a refused bind reports `ENOENT`;
//! - `2`: `socket(AF_ALG, …)` itself fails with `EAFNOSUPPORT`.
//!
//! Obeyed by the `AF_ALG` socket family in `narf-userspace`.

extern crate alloc;

use alloc::format;
use alloc::string::String;
use core::sync::atomic::{AtomicU32, Ordering};

use super::sys::{register_sysctl, SysctlEntry};
use crate::FsError;

/// `crypto.af_alg_restrict`, `proc_dointvec_minmax` over 0..=2.
static AF_ALG_RESTRICT: AtomicU32 = AtomicU32::new(1);

/// Current `crypto.af_alg_restrict` level (0, 1 or 2).
#[inline]
pub fn af_alg_restrict() -> u32 {
    AF_ALG_RESTRICT.load(Ordering::Relaxed)
}

/// Set `crypto.af_alg_restrict`, returning the previous level. Values above
/// 2 are refused, as the sysctl write is.
pub fn set_af_alg_restrict(level: u32) -> Result<u32, FsError> {
    if level > 2 {
        return Err(FsError::InvalidData);
    }
    Ok(AF_ALG_RESTRICT.swap(level, Ordering::Relaxed))
}

fn write_restrict(s: &str) -> Result<(), FsError> {
    let level = s.trim().parse::<u32>().map_err(|_| FsError::InvalidData)?;
    set_af_alg_restrict(level).map(|_| ())
}

/// Register every `/proc/sys/crypto/*` key.
pub fn register_all() {
    register_sysctl(SysctlEntry {
        path: "crypto/af_alg_restrict",
        read: || -> String { format!("{}\n", af_alg_restrict()) },
        write: Some(write_restrict),
        perms: 0o644,
    });
}
