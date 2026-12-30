// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Main Graphics GT (GT0) telemetry and sysfs attributes.
//!
//! Exposes GT0 telemetry and performance metrics under:
//! - `/sys/class/drm/card<N>/gt/` and `/sys/class/drm/card<N>/gt0/`:
//!   - `rps_cur_freq_mhz`: current operating / target frequency in MHz
//!   - `rps_act_freq_mhz`: actual measured operating frequency in MHz
//!   - `rc6_residency_ms`: render C6 (RC6) residency in milliseconds
//!   - `rc6p_residency_ms`: legacy RC6p residency (always 0)
//!   - `rc6pp_residency_ms`: legacy RC6pp residency (always 0)
//!   - `gt_min_freq_mhz`: minimum allowed frequency (RPn or range minimum)
//!   - `gt_max_freq_mhz`: maximum allowed frequency (RP0 or range maximum)
//!   - `gt_RP0_freq_mhz`: maximum dynamic frequency (RP0)
//!   - `gt_RP1_freq_mhz`: efficient / base frequency (RPe)
//!   - `gt_RPn_freq_mhz`: minimum hardware frequency (RPn)
//!   - `slpc_status`: "running", "disabled", or "unavailable"
//! - `/sys/class/drm/card<N>/device/tile0/gt0/` (Xe-style attributes):
//!   - `freq0/cur_freq`, `freq0/act_freq` (read-only, as in Linux xe)
//!   - `freq0/min_freq`, `freq0/max_freq`, `freq0/power_profile`
//!     (read-write, as in Linux xe; stores go through the SLPC mailbox
//!     and publish only on firmware acknowledgement)
//!   - `freq0/rp0_freq`, `freq0/rpe_freq`, `freq0/rpn_freq`
//!   - `gtidle/idle_residency_ms`: RC6 residency in ms
//!   - `gtidle/name`: "gt0-rc6\n"
//!
//! Values with no live source read empty rather than invented: Linux xe's
//! `cur_freq` is the frequency GuC PC requested from PCODE (`RPNSWREQ`,
//! xe_guc_pc.c) and `act_freq` the PCODE-resolved frequency
//! (xe_gt_freq.c), and i915's `rps_cur_freq_mhz` is the requested
//! frequency, so the SLPC range minimum is neither, and absent SLPC
//! status there are no fused caps to publish. Throttle reasons come
//! from `GT0_PERF_LIMIT_REASONS` (xe_gt_throttle.c; i915
//! `throttle_reason_*`, Gen11+ only) as `freq0/throttle/*` and
//! `throttle_reason_*`; where the register has no source they read
//! empty, never a constant zero.

use alloc::{format, string::String};
use narf_filesystem::{
    sysfs::{get_or_create_child, kobject_add_attr, kobject_add_writable_attr, Kobject},
    FsError,
};

use crate::intel_gpu_user::UserBackend;
use narf_lib::tcb_arena::TcbArc;

/// Telemetry metrics snapshot for the main graphics GT (GT0).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MainGtTelemetry {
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

impl MainGtTelemetry {
    /// Sample telemetry from a card's active `UserBackend`.
    pub fn from_backend(backend: &dyn UserBackend) -> Option<Self> {
        let status = backend.status()?;
        if status.epoch == 0 {
            return None;
        }
        let slpc = backend.main_gt_slpc_status();
        let rc6_ms = backend.main_gt_rc6_residency_ms();
        let act_freq_mhz = backend.main_gt_act_freq_mhz();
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
            cur_freq_mhz: backend.main_gt_cur_freq_mhz(),
            act_freq_mhz,
            throttle_reasons: backend.main_gt_throttle_reasons(),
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

/// Linux throttle reason bits in sysfs order (xe_gt_throttle.c
/// `freq0/throttle/*`, i915 `throttle_reason_*`): each attribute is
/// 0/1, empty where the perf-limit register has no source.
pub(crate) const THROTTLE_ATTRS: [(&str, &str, u32); 8] = [
    (
        "throttle_reason_pl1",
        "reason_pl1",
        crate::intel_gpu_slpc::THROTTLE_PL1,
    ),
    (
        "throttle_reason_pl2",
        "reason_pl2",
        crate::intel_gpu_slpc::THROTTLE_PL2,
    ),
    (
        "throttle_reason_pl4",
        "reason_pl4",
        crate::intel_gpu_slpc::THROTTLE_PL4,
    ),
    (
        "throttle_reason_thermal",
        "reason_thermal",
        crate::intel_gpu_slpc::THROTTLE_THERMAL,
    ),
    (
        "throttle_reason_prochot",
        "reason_prochot",
        crate::intel_gpu_slpc::THROTTLE_PROCHOT,
    ),
    (
        "throttle_reason_ratl",
        "reason_ratl",
        crate::intel_gpu_slpc::THROTTLE_RATL,
    ),
    (
        "throttle_reason_vr_thermalert",
        "reason_vr_thermalert",
        crate::intel_gpu_slpc::THROTTLE_VR_THERMALERT,
    ),
    (
        "throttle_reason_vr_tdc",
        "reason_vr_tdc",
        crate::intel_gpu_slpc::THROTTLE_VR_TDC,
    ),
];

pub(crate) fn throttle_bool(reasons: Option<u32>, mask: u32) -> String {
    reasons.map_or_else(String::new, |r| format!("{}\n", u32::from(r & mask != 0)))
}

/// Populate GT0 telemetry attributes on the card's sysfs nodes.
pub(crate) fn populate_card(
    card_index: u32,
    card_node: &TcbArc<Kobject>,
    dev_node: Option<&TcbArc<Kobject>>,
) {
    let resolve = move || {
        let card = crate::drm_registry::card(card_index)?;
        let backend = card.intel_user_backend()?;
        MainGtTelemetry::from_backend(backend.as_ref())
    };

    // 1) /sys/class/drm/card<N>/gt/ and /sys/class/drm/card<N>/gt0/
    for gt_name in ["gt", "gt0"] {
        let gt_kobj = get_or_create_child(card_node, gt_name);

        let r = resolve;
        kobject_add_attr(&gt_kobj, "rps_cur_freq_mhz", move || {
            r().map_or_else(String::new, |t| {
                t.cur_freq_mhz
                    .map_or_else(String::new, |v| format!("{v}\n"))
            })
        });
        let r = resolve;
        kobject_add_attr(&gt_kobj, "rps_act_freq_mhz", move || {
            r().map_or_else(String::new, |t| {
                t.act_freq_mhz
                    .map_or_else(String::new, |v| format!("{v}\n"))
            })
        });
        let r = resolve;
        kobject_add_attr(&gt_kobj, "rc6_residency_ms", move || {
            r().map_or_else(String::new, |t| {
                t.rc6_residency_ms
                    .map_or_else(String::new, |v| format!("{v}\n"))
            })
        });
        kobject_add_attr(&gt_kobj, "rc6p_residency_ms", move || "0\n".into());
        kobject_add_attr(&gt_kobj, "rc6pp_residency_ms", move || "0\n".into());

        let r = resolve;
        kobject_add_attr(&gt_kobj, "gt_min_freq_mhz", move || {
            r().map_or_else(String::new, |t| {
                t.min_freq_mhz
                    .map_or_else(String::new, |v| format!("{v}\n"))
            })
        });
        let r = resolve;
        kobject_add_attr(&gt_kobj, "gt_max_freq_mhz", move || {
            r().map_or_else(String::new, |t| {
                t.max_freq_mhz
                    .map_or_else(String::new, |v| format!("{v}\n"))
            })
        });
        let r = resolve;
        kobject_add_attr(&gt_kobj, "gt_RP0_freq_mhz", move || {
            r().map_or_else(String::new, |t| {
                t.rp0_freq_mhz
                    .map_or_else(String::new, |v| format!("{v}\n"))
            })
        });
        let r = resolve;
        kobject_add_attr(&gt_kobj, "gt_RP1_freq_mhz", move || {
            r().map_or_else(String::new, |t| {
                t.rpe_freq_mhz
                    .map_or_else(String::new, |v| format!("{v}\n"))
            })
        });
        let r = resolve;
        kobject_add_attr(&gt_kobj, "gt_RPn_freq_mhz", move || {
            r().map_or_else(String::new, |t| {
                t.rpn_freq_mhz
                    .map_or_else(String::new, |v| format!("{v}\n"))
            })
        });
        let r = resolve;
        kobject_add_attr(&gt_kobj, "slpc_status", move || {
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
        let r = resolve;
        kobject_add_attr(&gt_kobj, "throttle_reason_status", move || {
            throttle_bool(
                r().and_then(|t| t.throttle_reasons),
                crate::intel_gpu_slpc::PERF_LIMIT_REASONS_MASK,
            )
        });
        for (name, _, mask) in THROTTLE_ATTRS {
            let r = resolve;
            kobject_add_attr(&gt_kobj, name, move || {
                throttle_bool(r().and_then(|t| t.throttle_reasons), mask)
            });
        }
    }

    // 2) If dev_node is present: /sys/class/drm/card<N>/device/tile0/gt0/
    if let Some(dev) = dev_node {
        let tile0 = get_or_create_child(dev, "tile0");
        let gt0_dev = get_or_create_child(&tile0, "gt0");
        let freq0 = get_or_create_child(&gt0_dev, "freq0");
        let gtidle = get_or_create_child(&gt0_dev, "gtidle");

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
        for (attribute, min) in [("min_freq", true), ("max_freq", false)] {
            let r = resolve;
            kobject_add_writable_attr(
                &freq0,
                attribute,
                move || {
                    r().map_or_else(String::new, |t| {
                        let value = if min { t.min_freq_mhz } else { t.max_freq_mhz };
                        value.map_or_else(String::new, |v| format!("{v}\n"))
                    })
                },
                move |data| {
                    if !narf_filesystem::caller_capable(21) {
                        return Err(FsError::OperationNotPermitted);
                    }
                    let value = core::str::from_utf8(data)
                        .map_err(|_| FsError::InvalidData)?
                        .trim()
                        .parse::<u32>()
                        .map_err(|_| FsError::InvalidData)?;
                    let controls = crate::drm_registry::card(card_index)
                        .and_then(|card| card.intel_user_backend())
                        .and_then(|backend| backend.power_controls())
                        .ok_or(FsError::NoDevice)?;
                    if min {
                        controls.request_min_freq(value)?;
                    } else {
                        controls.request_max_freq(value)?;
                    }
                    Ok(())
                },
            );
        }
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
        kobject_add_writable_attr(
            &freq0,
            "power_profile",
            move || {
                r().map_or_else(String::new, |t| {
                    t.power_profile
                        .map_or_else(String::new, |v| format!("{v}\n"))
                })
            },
            move |data| {
                if !narf_filesystem::caller_capable(21) {
                    return Err(FsError::OperationNotPermitted);
                }
                // Linux xe power_profile_store accepts exactly these.
                let profile = match core::str::from_utf8(data)
                    .map_err(|_| FsError::InvalidData)?
                    .trim()
                {
                    "base" => crate::intel_gpu_slpc::PowerProfile::Base,
                    "power_saving" => crate::intel_gpu_slpc::PowerProfile::PowerSaving,
                    _ => return Err(FsError::InvalidData),
                };
                let controls = crate::drm_registry::card(card_index)
                    .and_then(|card| card.intel_user_backend())
                    .and_then(|backend| backend.power_controls())
                    .ok_or(FsError::NoDevice)?;
                controls.request_profile(profile)?;
                Ok(())
            },
        );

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
        kobject_add_attr(&gtidle, "name", move || "gt0-rc6\n".into());
    }
}

#[cfg(any(test, feature = "kernel-test"))]
#[path = "intel_gpu_gt_sysfs_tests.rs"]
mod tests;
