// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! File capabilities: the `security.capability` xattr an exec honours.
//!
//! Linux `security/commoncap.c`: `get_file_caps` reads the xattr of the
//! file being executed (`get_vfs_caps_from_disk`) and turns it into the new
//! permitted set (`bprm_caps_from_vfs_caps`: `pP' = (X & fP) | (pI & fI)`),
//! unless `kernel/capability.c::file_caps_enabled` is off (the `no_file_caps`
//! boot parameter). `/sys/kernel/fscaps` reports that switch
//! (`kernel/ksysfs.c::fscaps_show`).
//!
//! This module holds the switch and the pure decoding; the exec path
//! (`handlers::cap_bprm_creds_from_file`) reads the xattr and applies it.

use core::sync::atomic::{AtomicBool, Ordering};

/// `file_caps_enabled`: 1 unless booted with `no_file_caps`.
static FILE_CAPS_ENABLED: AtomicBool = AtomicBool::new(true);

/// Whether an exec honours `security.capability` (`file_caps_enabled`).
pub(crate) fn enabled() -> bool {
    FILE_CAPS_ENABLED.load(Ordering::Relaxed)
}

/// Apply `no_file_caps` (`__setup("no_file_caps", file_caps_disable)`) and
/// publish the switch as `/sys/kernel/fscaps`.
pub(crate) fn install() {
    if narf_boot::args().has_flag("no_file_caps") {
        FILE_CAPS_ENABLED.store(false, Ordering::Relaxed);
    }
    narf_filesystem::sysfs::install_fscaps_hook(enabled);
}

/// `VFS_CAP_REVISION_MASK` and the revisions (`include/uapi/linux/capability.h`).
pub(crate) const VFS_CAP_REVISION_MASK: u32 = 0xFF00_0000;
const VFS_CAP_REVISION_1: u32 = 0x0100_0000;
const VFS_CAP_REVISION_2: u32 = 0x0200_0000;
const VFS_CAP_REVISION_3: u32 = 0x0300_0000;
/// `VFS_CAP_FLAGS_EFFECTIVE`: the legacy "raise everything permitted" bit.
const VFS_CAP_FLAGS_EFFECTIVE: u32 = 0x0000_0001;
/// `XATTR_CAPS_SZ_1` / `_2` / `_3`: magic plus one or two
/// `{permitted, inheritable}` words, plus v3's `rootid`.
const XATTR_CAPS_SZ_1: usize = 4 + 2 * 4;
const XATTR_CAPS_SZ_2: usize = 4 + 2 * 2 * 4;
const XATTR_CAPS_SZ_3: usize = XATTR_CAPS_SZ_2 + 4;

const EINVAL: i64 = 22;
const ERANGE: i64 = 34;

/// `struct cpu_vfs_cap_data` before the root-id check: the decoded xattr.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct VfsCaps {
    pub magic_etc: u32,
    pub permitted: u64,
    pub inheritable: u64,
    /// The v3 `rootid` (a uid in the filesystem's user namespace). `None`
    /// for v1/v2, whose root is uid 0 of that namespace.
    pub rootid: Option<u32>,
}

fn le32(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

/// `get_vfs_caps_from_disk`'s decoding of the raw value, after
/// `__vfs_getxattr(.., XATTR_NAME_CAPS, &data, XATTR_CAPS_SZ)`:
///
/// ```text
/// if (size < sizeof(magic_etc)) return -EINVAL;
/// switch (magic_etc & VFS_CAP_REVISION_MASK) {
/// case VFS_CAP_REVISION_1: if (size != XATTR_CAPS_SZ_1) return -EINVAL; break;
/// case VFS_CAP_REVISION_2: if (size != XATTR_CAPS_SZ_2) return -EINVAL; break;
/// case VFS_CAP_REVISION_3: if (size != XATTR_CAPS_SZ_3) return -EINVAL;
///         rootkuid = make_kuid(fs_ns, le32_to_cpu(nscaps->rootid)); break;
/// default: return -EINVAL;
/// }
/// ```
///
/// A value larger than the `XATTR_CAPS_SZ` buffer is `-ERANGE`, as
/// `__vfs_getxattr` answers. `valid_mask` is `CAP_VALID_MASK`. Errors are
/// positive errnos.
pub(crate) fn decode(data: &[u8], valid_mask: u64) -> Result<VfsCaps, i64> {
    if data.len() > XATTR_CAPS_SZ_3 {
        return Err(ERANGE);
    }
    if data.len() < 4 {
        return Err(EINVAL);
    }
    let magic_etc = le32(data, 0);
    let want = match magic_etc & VFS_CAP_REVISION_MASK {
        VFS_CAP_REVISION_1 => XATTR_CAPS_SZ_1,
        VFS_CAP_REVISION_2 => XATTR_CAPS_SZ_2,
        VFS_CAP_REVISION_3 => XATTR_CAPS_SZ_3,
        _ => return Err(EINVAL),
    };
    if data.len() != want {
        return Err(EINVAL);
    }
    let mut permitted = u64::from(le32(data, 4));
    let mut inheritable = u64::from(le32(data, 8));
    // "Rev1 had just a single 32-bit word, later expanded to a second one
    // for the high bits."
    if magic_etc & VFS_CAP_REVISION_MASK != VFS_CAP_REVISION_1 {
        permitted |= u64::from(le32(data, 12)) << 32;
        inheritable |= u64::from(le32(data, 16)) << 32;
    }
    let rootid = (magic_etc & VFS_CAP_REVISION_MASK == VFS_CAP_REVISION_3).then(|| le32(data, 20));
    Ok(VfsCaps {
        magic_etc,
        permitted: permitted & valid_mask,
        inheritable: inheritable & valid_mask,
        rootid,
    })
}

/// What `bprm_caps_from_vfs_caps` decided.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct FileCapsGrant {
    /// The new permitted set, `pP' = (X & fP) | (pI & fI)`.
    pub permitted: u64,
    /// `VFS_CAP_FLAGS_EFFECTIVE`: raise pE' to pP'.
    pub effective: bool,
    /// The file had a capability xattr at all (`has_fcap`).
    pub has_fcap: bool,
}

/// `bprm_caps_from_vfs_caps(caps, bprm, &effective, &has_fcap)`:
///
/// ```text
/// if (caps->magic_etc & VFS_CAP_FLAGS_EFFECTIVE) *effective = true;
/// if (caps->magic_etc & VFS_CAP_REVISION_MASK)   *has_fcap = true;
/// new->cap_permitted.val = (new->cap_bset.val & caps->permitted.val) |
///                          (new->cap_inheritable.val & caps->inheritable.val);
/// if (caps->permitted.val & ~new->cap_permitted.val)
///         /* insufficient to execute correctly */
///         ret = -EPERM;
/// return *effective ? ret : 0;
/// ```
///
/// `Err(EPERM)` (positive) fails the exec: a legacy (effective-bit) binary
/// that would not get every capability its file grants.
pub(crate) fn grant(caps: &VfsCaps, bset: u64, inheritable: u64) -> Result<FileCapsGrant, i64> {
    const EPERM: i64 = 1;
    let effective = caps.magic_etc & VFS_CAP_FLAGS_EFFECTIVE != 0;
    let has_fcap = caps.magic_etc & VFS_CAP_REVISION_MASK != 0;
    let permitted = (bset & caps.permitted) | (inheritable & caps.inheritable);
    if effective && caps.permitted & !permitted != 0 {
        return Err(EPERM);
    }
    Ok(FileCapsGrant {
        permitted,
        effective,
        has_fcap,
    })
}

fn smoke_file_caps_decode_and_grant() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    const FULL: u64 = (1 << 41) - 1;
    let v2 = |magic: u32, p: [u32; 2], i: [u32; 2]| {
        let mut b = alloc::vec::Vec::new();
        for w in [magic, p[0], i[0], p[1], i[1]] {
            b.extend_from_slice(&w.to_le_bytes());
        }
        b
    };
    // cap_net_raw+ep (setcap's encoding: v2, effective, bit 13).
    let net_raw = v2(VFS_CAP_REVISION_2 | 1, [1 << 13, 0], [0, 0]);
    let Ok(caps) = decode(&net_raw, FULL) else {
        return TestResult::Fail("a v2 value did not decode");
    };
    if caps.permitted != 1 << 13 || caps.rootid.is_some() {
        return TestResult::Fail("v2 permitted word or rootid wrong");
    }
    match grant(&caps, FULL, 0) {
        Ok(g) if g.permitted == 1 << 13 && g.effective && g.has_fcap => {}
        _ => return TestResult::Fail("pP' = X & fP with the effective bit"),
    }
    // The bounding set lacks the forced capability: a legacy binary is EPERM,
    // a capability-aware one (no effective bit) just runs without it.
    if grant(&caps, FULL & !(1 << 13), 0) != Err(1) {
        return TestResult::Fail("an effective-bit binary short of fP was not EPERM");
    }
    let aware = decode(&v2(VFS_CAP_REVISION_2, [1 << 13, 0], [0, 0]), FULL).unwrap_or(caps);
    match grant(&aware, 0, 0) {
        Ok(g) if g.permitted == 0 && !g.effective => {}
        _ => return TestResult::Fail("a capability-aware binary was refused"),
    }
    // fI & pI, and the high word.
    let inh = decode(&v2(VFS_CAP_REVISION_2, [0, 0], [0, 1 << 6]), FULL).unwrap_or(caps);
    match grant(&inh, FULL, 1 << 38) {
        Ok(g) if g.permitted == 1 << 38 => {}
        _ => return TestResult::Fail("pI & fI lost the high word"),
    }
    // Sizes and revisions.
    if decode(&net_raw[..19], FULL) != Err(EINVAL)
        || decode(&[0u8; 3], FULL) != Err(EINVAL)
        || decode(&v2(0x0400_0000, [0, 0], [0, 0]), FULL) != Err(EINVAL)
        || decode(&[0u8; 25], FULL) != Err(ERANGE)
    {
        return TestResult::Fail("a malformed value was not EINVAL/ERANGE");
    }
    let mut v1 = alloc::vec::Vec::new();
    for w in [VFS_CAP_REVISION_1, 1 << 7, 0] {
        v1.extend_from_slice(&w.to_le_bytes());
    }
    if decode(&v1, FULL).map(|c| c.permitted) != Ok(1 << 7) {
        return TestResult::Fail("a v1 value did not decode");
    }
    let mut v3 = net_raw.clone();
    v3[3] = 0x03;
    v3.extend_from_slice(&1000u32.to_le_bytes());
    if decode(&v3, FULL).map(|c| c.rootid) != Ok(Some(1000)) {
        return TestResult::Fail("a v3 value lost its rootid");
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!("userspace/file_caps", smoke_file_caps_decode_and_grant);
