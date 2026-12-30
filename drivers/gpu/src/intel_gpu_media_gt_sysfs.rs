// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Standalone Media GT (GT1) telemetry and sysfs attributes.
//!
//! Exposes GT1 telemetry for Meteor Lake and Arrow Lake under:
//! - `/sys/class/drm/card<N>/gt1/` (i915-style telemetry attributes):
//!   - `rps_cur_freq_mhz`: current operating / target frequency in MHz
//!   - `rps_act_freq_mhz`: actual measured operating frequency in MHz
//!   - `rc6_residency_ms`: media C6 (MC6) residency in milliseconds
//!   - `rc6p_residency_ms`: legacy RC6p residency (always 0)
//!   - `rc6pp_residency_ms`: legacy RC6pp residency (always 0)
//!   - `gt_min_freq_mhz`: minimum allowed frequency (RPn or range minimum)
//!   - `gt_max_freq_mhz`: maximum allowed frequency (RP0 or range maximum)
//!   - `gt_RP0_freq_mhz`: maximum dynamic frequency (RP0)
//!   - `gt_RP1_freq_mhz`: efficient / base frequency (RPe)
//!   - `gt_RPn_freq_mhz`: minimum hardware frequency (RPn)
//!   - `slpc_status`: "running", "disabled", or "unavailable"
//!   - `slpc_power_profile`: "base" or "power_saving"
//! - `/sys/class/drm/card<N>/device/tile0/gt1/` (Xe-style attributes):
//!   - `freq0/cur_freq`, `freq0/act_freq`, `freq0/min_freq`, `freq0/max_freq`
//!   - `freq0/rp0_freq`, `freq0/rpe_freq`, `freq0/rpn_freq`, `freq0/power_profile`
//!   - `gtidle/name`: "gt1-mc\n"
//!   - `gtidle/idle_residency_ms`: MC6 residency in ms
//!   - `gtidle/idle_status`: "gt-c6\n" or "gt-c0\n"
//!   - `gtidle/gt1-mc`: MC6 residency in ms
//!
//! Values with no live source read empty rather than invented, as on GT0:
//! cur is the GuC-PC-requested frequency (`RPNSWREQ` through GT1's GSI
//! window) and act the PCODE-resolved one (Linux xe_gt_freq.c), so the
//! SLPC range minimum is neither, and absent SLPC status there are no
//! fused media caps to publish. Throttle reasons come from
//! `MTL_MEDIA_PERF_LIMIT_REASONS` (xe_gt_throttle.c) as
//! `freq0/throttle/*` and `throttle_reason_*`.

use alloc::{format, string::String};
use narf_filesystem::sysfs::{get_or_create_child, kobject_add_attr, Kobject};

use crate::intel_gpu_gt_sysfs::{throttle_bool, THROTTLE_ATTRS};
use crate::intel_gpu_user::UserBackend;
use narf_lib::tcb_arena::TcbArc;

/// Telemetry metrics snapshot for the standalone Media GT (GT1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MediaGtTelemetry {
    pub cur_freq_mhz: Option<u32>,
    pub act_freq_mhz: Option<u32>,
    pub throttle_reasons: Option<u32>,
    pub rc6_residency_ms: Option<u64>,
    pub min_freq_mhz: Option<u32>,
    pub max_freq_mhz: Option<u32>,
    pub rp0_freq_mhz: Option<u32>,
    pub rpe_freq_mhz: Option<u32>,
    pub rpn_freq_mhz: Option<u32>,
    pub is_running: bool,
    pub power_profile: Option<&'static str>,
    pub idle_status: Option<&'static str>,
}

impl MediaGtTelemetry {
    /// Sample telemetry from a card's active `UserBackend`.
    pub fn from_backend(backend: &dyn UserBackend) -> Option<Self> {
        backend.media_gt()?;
        let slpc = backend.media_gt_slpc_status();
        let rc6_ms = backend.media_gt_rc6_residency_ms();
        let act_freq_mhz = backend.media_gt_act_freq_mhz();
        let idle_status = match act_freq_mhz {
            Some(0) => Some("gt-c6"),
            Some(_) => Some("gt-c0"),
            None => None,
        };
        let (range, limits, power_profile) = match slpc {
            Some(status) => (
                Some(status.range),
                Some(status.limits),
                Some(match status.profile {
                    crate::intel_gpu_slpc::PowerProfile::Base => "base",
                    crate::intel_gpu_slpc::PowerProfile::PowerSaving => "power_saving",
                }),
            ),
            None => (None, None, None),
        };
        Some(Self {
            cur_freq_mhz: backend.media_gt_cur_freq_mhz(),
            act_freq_mhz,
            throttle_reasons: backend.media_gt_throttle_reasons(),
            rc6_residency_ms: rc6_ms,
            min_freq_mhz: range.map(|r| r.min_mhz),
            max_freq_mhz: range.map(|r| r.max_mhz),
            rp0_freq_mhz: limits.map(|l| l.rp0_mhz),
            rpe_freq_mhz: limits.map(|l| l.rpe_mhz),
            rpn_freq_mhz: limits.map(|l| l.rpn_mhz),
            is_running: slpc.is_some(),
            power_profile,
            idle_status,
        })
    }
}

/// Populate GT1 telemetry attributes on the card's sysfs nodes.
pub(crate) fn populate_card(
    card_index: u32,
    card_node: &TcbArc<Kobject>,
    dev_node: Option<&TcbArc<Kobject>>,
) {
    // 1) /sys/class/drm/card<N>/gt1/ directory
    let gt1_kobj = get_or_create_child(card_node, "gt1");

    let resolve = move || {
        let card = crate::drm_registry::card(card_index)?;
        let backend = card.intel_user_backend()?;
        MediaGtTelemetry::from_backend(backend.as_ref())
    };

    // Card-level gt1 attributes
    {
        let r = resolve;
        kobject_add_attr(&gt1_kobj, "rps_cur_freq_mhz", move || {
            r().map_or_else(String::new, |t| {
                t.cur_freq_mhz
                    .map_or_else(String::new, |v| format!("{v}\n"))
            })
        });
    }
    {
        let r = resolve;
        kobject_add_attr(&gt1_kobj, "rps_act_freq_mhz", move || {
            r().map_or_else(String::new, |t| {
                t.act_freq_mhz
                    .map_or_else(String::new, |v| format!("{v}\n"))
            })
        });
    }
    {
        let r = resolve;
        kobject_add_attr(&gt1_kobj, "rc6_residency_ms", move || {
            r().map_or_else(String::new, |t| {
                t.rc6_residency_ms
                    .map_or_else(String::new, |v| format!("{v}\n"))
            })
        });
    }
    {
        kobject_add_attr(&gt1_kobj, "rc6p_residency_ms", move || "0\n".into());
    }
    {
        kobject_add_attr(&gt1_kobj, "rc6pp_residency_ms", move || "0\n".into());
    }
    {
        let r = resolve;
        kobject_add_attr(&gt1_kobj, "gt_min_freq_mhz", move || {
            r().map_or_else(String::new, |t| {
                t.min_freq_mhz
                    .map_or_else(String::new, |v| format!("{v}\n"))
            })
        });
    }
    {
        let r = resolve;
        kobject_add_attr(&gt1_kobj, "gt_max_freq_mhz", move || {
            r().map_or_else(String::new, |t| {
                t.max_freq_mhz
                    .map_or_else(String::new, |v| format!("{v}\n"))
            })
        });
    }
    {
        let r = resolve;
        kobject_add_attr(&gt1_kobj, "gt_RP0_freq_mhz", move || {
            r().map_or_else(String::new, |t| {
                t.rp0_freq_mhz
                    .map_or_else(String::new, |v| format!("{v}\n"))
            })
        });
    }
    {
        let r = resolve;
        kobject_add_attr(&gt1_kobj, "gt_RP1_freq_mhz", move || {
            r().map_or_else(String::new, |t| {
                t.rpe_freq_mhz
                    .map_or_else(String::new, |v| format!("{v}\n"))
            })
        });
    }
    {
        let r = resolve;
        kobject_add_attr(&gt1_kobj, "gt_RPn_freq_mhz", move || {
            r().map_or_else(String::new, |t| {
                t.rpn_freq_mhz
                    .map_or_else(String::new, |v| format!("{v}\n"))
            })
        });
    }
    {
        let r = resolve;
        kobject_add_attr(&gt1_kobj, "slpc_status", move || {
            r().map_or_else(
                || "unavailable\n".into(),
                |t| {
                    if t.is_running {
                        "running\n".into()
                    } else {
                        "disabled\n".into()
                    }
                },
            )
        });
    }
    {
        let r = resolve;
        kobject_add_attr(&gt1_kobj, "slpc_power_profile", move || {
            r().map_or_else(String::new, |t| {
                t.power_profile
                    .map_or_else(String::new, |v| format!("{v}\n"))
            })
        });
    }
    {
        let r = resolve;
        kobject_add_attr(&gt1_kobj, "throttle_reason_status", move || {
            throttle_bool(
                r().and_then(|t| t.throttle_reasons),
                crate::intel_gpu_slpc::PERF_LIMIT_REASONS_MASK,
            )
        });
        for (name, _, mask) in THROTTLE_ATTRS {
            let r = resolve;
            kobject_add_attr(&gt1_kobj, name, move || {
                throttle_bool(r().and_then(|t| t.throttle_reasons), mask)
            });
        }
    }

    // 2) If dev_node is present: /sys/class/drm/card<N>/device/tile0/gt1/
    if let Some(dev) = dev_node {
        let tile0 = get_or_create_child(dev, "tile0");
        let gt1_dev = get_or_create_child(&tile0, "gt1");
        let freq0 = get_or_create_child(&gt1_dev, "freq0");
        let gtidle = get_or_create_child(&gt1_dev, "gtidle");

        let r = resolve;
        kobject_add_attr(&freq0, "cur_freq", move || {
            r().map_or_else(String::new, |t| {
                t.cur_freq_mhz
                    .map_or_else(String::new, |v| format!("{v}\n"))
            })
        });
        let r = resolve;
        kobject_add_attr(&freq0, "act_freq", move || {
            r().map_or_else(String::new, |t| {
                t.act_freq_mhz
                    .map_or_else(String::new, |v| format!("{v}\n"))
            })
        });
        let r = resolve;
        kobject_add_attr(&freq0, "min_freq", move || {
            r().map_or_else(String::new, |t| {
                t.min_freq_mhz
                    .map_or_else(String::new, |v| format!("{v}\n"))
            })
        });
        let r = resolve;
        kobject_add_attr(&freq0, "max_freq", move || {
            r().map_or_else(String::new, |t| {
                t.max_freq_mhz
                    .map_or_else(String::new, |v| format!("{v}\n"))
            })
        });
        let r = resolve;
        kobject_add_attr(&freq0, "rp0_freq", move || {
            r().map_or_else(String::new, |t| {
                t.rp0_freq_mhz
                    .map_or_else(String::new, |v| format!("{v}\n"))
            })
        });
        let r = resolve;
        kobject_add_attr(&freq0, "rpe_freq", move || {
            r().map_or_else(String::new, |t| {
                t.rpe_freq_mhz
                    .map_or_else(String::new, |v| format!("{v}\n"))
            })
        });
        let r = resolve;
        kobject_add_attr(&freq0, "rpn_freq", move || {
            r().map_or_else(String::new, |t| {
                t.rpn_freq_mhz
                    .map_or_else(String::new, |v| format!("{v}\n"))
            })
        });
        let r = resolve;
        kobject_add_attr(&freq0, "power_profile", move || {
            r().map_or_else(String::new, |t| {
                t.power_profile
                    .map_or_else(String::new, |v| format!("{v}\n"))
            })
        });

        let throttle = get_or_create_child(&freq0, "throttle");
        let r = resolve;
        kobject_add_attr(&throttle, "status", move || {
            throttle_bool(
                r().and_then(|t| t.throttle_reasons),
                crate::intel_gpu_slpc::PERF_LIMIT_REASONS_MASK,
            )
        });
        for (_, name, mask) in THROTTLE_ATTRS {
            let r = resolve;
            kobject_add_attr(&throttle, name, move || {
                throttle_bool(r().and_then(|t| t.throttle_reasons), mask)
            });
        }

        kobject_add_attr(&gtidle, "name", move || "gt1-mc\n".into());
        let r = resolve;
        kobject_add_attr(&gtidle, "idle_residency_ms", move || {
            r().map_or_else(String::new, |t| {
                t.rc6_residency_ms
                    .map_or_else(String::new, |v| format!("{v}\n"))
            })
        });
        let r = resolve;
        kobject_add_attr(&gtidle, "idle_status", move || {
            r().map_or_else(String::new, |t| {
                t.idle_status.map_or_else(String::new, |v| format!("{v}\n"))
            })
        });
        let r = resolve;
        kobject_add_attr(&gtidle, "gt1-mc", move || {
            r().map_or_else(String::new, |t| {
                t.rc6_residency_ms
                    .map_or_else(String::new, |v| format!("{v}\n"))
            })
        });
    }
}

#[cfg(any(test, feature = "kernel-test"))]
#[path = "intel_gpu_media_gt_sysfs_tests.rs"]
mod tests;
