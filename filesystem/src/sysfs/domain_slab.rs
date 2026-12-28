// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `/sys/kernel/mm/domain_slab/` — per-domain slab control (#4165 slice 2).
//!
//! NARF-specific surface (no Linux counterpart): each protection domain
//! gets a directory `domain<N>/` (N = 0..=15, the PKS/MTE budget) with
//!
//!   * `limit_bytes` (0644, root-writable) — hard cap on the domain's live
//!     usage and footprint in its own slab. `0` or `max` means unlimited.
//!     An allocation that would cross the cap is refused there; for a
//!     driver (domains 9 to 13) it then comes from the shared heap and is
//!     counted in `shared_fallbacks`. Lowering the cap below current usage evicts
//!     nothing live. The caps of domains 0 and 8 (FRAME and USERSPACE_K, which
//!     system calls run as) have no effect: both allocate from the shared heap.
//!   * `watermark_bytes` (0644, root-writable) — soft threshold; crossing
//!     it flags the domain for background reclaim of its empty pages.
//!     `0` disables. Must not exceed a nonzero `limit_bytes` (EINVAL).
//!   * `usage_bytes`, `footprint_bytes`, `peak_usage_bytes`,
//!     `live_objects`, `pages`, `empty_pages`, `allocs`, `frees`,
//!     `cross_domain_frees`, `deferred_queued`, `deferred_drained`,
//!     `deferred_overflow`, `deferred_leaked_bytes`,
//!     `deferred_pending`, `quota_rejects`, `quarantine_fallbacks`,
//!     `quarantine_bytes`, `protected`, `reclaim_pages`,
//!     `large_live` (0444) — accounting snapshot.
//!   * `reclaim` (0200, root write-only) — write `1` to return the
//!     domain's empty slab pages to the buddy now.
//!
//! The top level carries `enabled` (0644; the `domain_slab` boot flag's
//! runtime toggle — turning it off stops new domain allocations, existing
//! blocks still free home by owner) plus `total_usage_bytes` /
//! `total_footprint_bytes` aggregates for footprint budgeting.

use alloc::format;
use alloc::string::String;

use narf_lib::id::DomainId;
use narf_memory::slab::domain::{self, DomainSlabStats, N_DOMAINS};

use super::{
    attr_mode::kobject_set_attr_mode, get_or_create_child, kobject_add_attr,
    kobject_add_writable_attr, Kobject,
};
use crate::FsError;
use narf_lib::tcb_arena::TcbArc;

fn parse_bytes(buf: &[u8]) -> Result<usize, FsError> {
    let s = core::str::from_utf8(buf).map_err(|_| FsError::InvalidData)?;
    let s = s.trim();
    if s == "max" {
        return Ok(0);
    }
    // Plain bytes, or a K/M/G suffix (binary), cgroup-style.
    let (digits, mult) = match s.strip_suffix(['K', 'k']) {
        Some(d) => (d, 1usize << 10),
        None => match s.strip_suffix(['M', 'm']) {
            Some(d) => (d, 1usize << 20),
            None => match s.strip_suffix(['G', 'g']) {
                Some(d) => (d, 1usize << 30),
                None => (s, 1usize),
            },
        },
    };
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(FsError::InvalidData);
    }
    digits
        .parse::<usize>()
        .ok()
        .and_then(|v| v.checked_mul(mult))
        .ok_or(FsError::InvalidData)
}

fn show_limit(v: usize) -> String {
    if v == 0 {
        String::from("max\n")
    } else {
        format!("{v}\n")
    }
}

fn stat(domain: DomainId, f: fn(&DomainSlabStats) -> String) -> impl Fn() -> String {
    move || f(&domain::stats(domain))
}

/// Populate `/sys/kernel/mm/domain_slab/`.
pub(super) fn populate(mm: &TcbArc<Kobject>) {
    let dir = get_or_create_child(mm, "domain_slab");
    kobject_add_writable_attr(
        &dir,
        "enabled",
        || format!("{}\n", u32::from(domain::enabled())),
        |b| {
            let v = parse_bytes(b)?;
            if v > 1 {
                return Err(FsError::InvalidData);
            }
            domain::set_enabled(v == 1);
            Ok(())
        },
    );
    kobject_set_attr_mode(&dir, "enabled", 0o644);
    kobject_add_attr(&dir, "phase", || {
        String::from(match domain::phase() {
            domain::BootstrapPhase::PreDomain => "pre-domain\n",
            domain::BootstrapPhase::Transition => "transition\n",
            domain::BootstrapPhase::Ready => "ready\n",
        })
    });
    kobject_add_writable_attr(
        &dir,
        "total_limit_bytes",
        || show_limit(domain::global_limit()),
        |b| {
            domain::set_global_limit(parse_bytes(b)?);
            Ok(())
        },
    );
    kobject_set_attr_mode(&dir, "total_limit_bytes", 0o644);
    kobject_add_attr(&dir, "total_usage_bytes", || {
        let total: usize = (0..N_DOMAINS)
            .map(|d| domain::stats(DomainId::new(d as u8)).usage_bytes)
            .sum();
        format!("{total}\n")
    });
    kobject_add_attr(&dir, "total_footprint_bytes", || {
        format!("{}\n", domain::global_footprint())
    });
    for d in 0..N_DOMAINS {
        let domain = DomainId::new(d as u8);
        let sub = get_or_create_child(&dir, &format!("domain{d}"));
        kobject_add_writable_attr(
            &sub,
            "limit_bytes",
            stat(domain, |s| show_limit(s.limit_bytes)),
            move |b| domain::set_limit(domain, parse_bytes(b)?).map_err(|_| FsError::InvalidData),
        );
        kobject_set_attr_mode(&sub, "limit_bytes", 0o644);
        kobject_add_writable_attr(
            &sub,
            "watermark_bytes",
            stat(domain, |s| format!("{}\n", s.watermark_bytes)),
            move |b| {
                domain::set_watermark(domain, parse_bytes(b)?).map_err(|_| FsError::InvalidData)
            },
        );
        kobject_set_attr_mode(&sub, "watermark_bytes", 0o644);
        kobject_add_writable_attr(
            &sub,
            "reclaim",
            || String::from("0\n"),
            move |b| {
                if parse_bytes(b)? != 1 {
                    return Err(FsError::InvalidData);
                }
                let _ = domain::reclaim_domain(domain, usize::MAX);
                Ok(())
            },
        );
        kobject_set_attr_mode(&sub, "reclaim", 0o200);
        kobject_add_attr(
            &sub,
            "usage_bytes",
            stat(domain, |s| format!("{}\n", s.usage_bytes)),
        );
        kobject_add_attr(
            &sub,
            "footprint_bytes",
            stat(domain, |s| format!("{}\n", s.footprint_bytes)),
        );
        kobject_add_attr(
            &sub,
            "peak_usage_bytes",
            stat(domain, |s| format!("{}\n", s.peak_usage_bytes)),
        );
        kobject_add_attr(
            &sub,
            "live_objects",
            stat(domain, |s| format!("{}\n", s.live_objects)),
        );
        kobject_add_attr(&sub, "pages", stat(domain, |s| format!("{}\n", s.pages)));
        kobject_add_attr(
            &sub,
            "empty_pages",
            stat(domain, |s| format!("{}\n", s.empty_pages)),
        );
        kobject_add_attr(&sub, "allocs", stat(domain, |s| format!("{}\n", s.allocs)));
        kobject_add_attr(&sub, "frees", stat(domain, |s| format!("{}\n", s.frees)));
        kobject_add_attr(
            &sub,
            "cross_domain_frees",
            stat(domain, |s| format!("{}\n", s.cross_domain_frees)),
        );
        kobject_add_attr(
            &sub,
            "deferred_queued",
            stat(domain, |s| format!("{}\n", s.deferred_queued)),
        );
        kobject_add_attr(
            &sub,
            "deferred_drained",
            stat(domain, |s| format!("{}\n", s.deferred_drained)),
        );
        kobject_add_attr(
            &sub,
            "deferred_overflow",
            stat(domain, |s| format!("{}\n", s.deferred_overflow)),
        );
        kobject_add_attr(
            &sub,
            "deferred_leaked_bytes",
            stat(domain, |s| format!("{}\n", s.deferred_leaked_bytes)),
        );
        kobject_add_attr(
            &sub,
            "deferred_pending",
            stat(domain, |s| format!("{}\n", s.deferred_pending)),
        );
        kobject_add_attr(
            &sub,
            "quota_rejects",
            stat(domain, |s| format!("{}\n", s.quota_rejects)),
        );
        kobject_add_attr(
            &sub,
            "quarantine_fallbacks",
            stat(domain, |s| format!("{}\n", s.quarantine_fallbacks)),
        );
        kobject_add_attr(
            &sub,
            "quarantine_bytes",
            stat(domain, |s| format!("{}\n", s.quarantine_bytes)),
        );
        kobject_add_attr(
            &sub,
            "protected",
            stat(domain, |s| format!("{}\n", u32::from(s.protected))),
        );
        kobject_add_attr(
            &sub,
            "reclaim_pages",
            stat(domain, |s| format!("{}\n", s.reclaim_pages)),
        );
        kobject_add_attr(
            &sub,
            "large_live",
            stat(domain, |s| format!("{}\n", s.large_live)),
        );
    }
}

fn smoke_sysfs_domain_slab_attrs() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    let mm = get_or_create_child(&get_or_create_child(&super::get_root(), "kernel"), "mm");
    populate(&mm);
    let Some(dir) = mm.get_child("domain_slab") else {
        return TestResult::Fail("/sys/kernel/mm/domain_slab missing");
    };
    let Some(sub) = dir.get_child("domain9") else {
        return TestResult::Fail("domain9 directory missing");
    };
    // Root-writable limit, read-only accounting, write-only reclaim.
    if sub.attr_mode("limit_bytes") != Some(0o644)
        || sub.attr_mode("watermark_bytes") != Some(0o644)
        || sub.attr_mode("reclaim") != Some(0o200)
    {
        return TestResult::Fail("domain_slab attr modes are not root-controlled");
    }
    for name in [
        "usage_bytes",
        "footprint_bytes",
        "peak_usage_bytes",
        "live_objects",
        "pages",
        "empty_pages",
        "quota_rejects",
        "quarantine_fallbacks",
        "quarantine_bytes",
        "protected",
        "cross_domain_frees",
        "deferred_queued",
        "deferred_drained",
        "deferred_overflow",
        "deferred_leaked_bytes",
        "deferred_pending",
    ] {
        if !sub.attr_show(name).unwrap_or_default().ends_with('\n') {
            return TestResult::Fail("a domain_slab accounting attr is missing");
        }
    }
    // Limit write/read round-trip incl. suffix + max, then restore.
    // The watermark must be cleared first: the default watermark
    // (1 MiB) exceeds the 64K limit written below, and `set_limit`
    // rightly refuses a limit below the watermark in force — so
    // without this the very first store fails on a fresh domain.
    // Save and restore both attrs (limit first, then watermark, so
    // the restored watermark never exceeds the restored limit).
    let before = sub.attr_show("limit_bytes").unwrap_or_default();
    let before_watermark = sub.attr_show("watermark_bytes").unwrap_or_default();
    if sub.attr_store("watermark_bytes", b"0") != Some(Ok(())) {
        return TestResult::Fail("watermark_bytes clear failed");
    }
    if sub.attr_store("limit_bytes", b"64K\n") != Some(Ok(()))
        || sub.attr_show("limit_bytes").as_deref() != Some("65536\n")
        || sub.attr_store("watermark_bytes", b"128K") != Some(Err(FsError::InvalidData))
        || sub.attr_store("limit_bytes", b"junk") != Some(Err(FsError::InvalidData))
        || sub.attr_store("limit_bytes", b"max") != Some(Ok(()))
        || sub.attr_show("limit_bytes").as_deref() != Some("max\n")
    {
        let _ = sub.attr_store("limit_bytes", before.trim().as_bytes());
        let _ = sub.attr_store("watermark_bytes", before_watermark.trim().as_bytes());
        return TestResult::Fail("limit_bytes store/show semantics wrong");
    }
    if sub.attr_store("limit_bytes", before.trim().as_bytes()) != Some(Ok(()))
        || sub.attr_store("watermark_bytes", before_watermark.trim().as_bytes()) != Some(Ok(()))
    {
        return TestResult::Fail("limit_bytes restore failed");
    }
    if dir.attr_show("enabled").is_none() || dir.attr_show("total_footprint_bytes").is_none() {
        return TestResult::Fail("domain_slab top-level attrs missing");
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!(
    "filesystem/sysfs/domain_slab",
    smoke_sysfs_domain_slab_attrs
);
