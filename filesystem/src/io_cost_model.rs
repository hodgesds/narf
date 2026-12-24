// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! cgroup v2 `io.cost.model` line codec (#4117 remainder).
//!
//! Linux `block/blk-iocost.c` takes the device cost model as one
//! line per device: `MAJ:MIN ctrl=user model=linear rbps=…
//! rseqiops=… rrandiops=… wbps=… wseqiops=… wrandiops=…`, with
//! `ctrl=auto` / `model=auto` asking the kernel to derive values
//! from the device. The `io.cost.qos` parser landed separately;
//! this is the model half: parse, range-validate, and render the
//! line back exactly, so the file can be published without
//! inventing numbers. The cost enforcement loop and
//! `memory.min`/`low` protection remain the #4117 remainder.

use alloc::string::String;

/// Who supplies the coefficients.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ctrl {
    /// Kernel-derived from the device (`ctrl=auto`).
    Auto,
    /// User-supplied (`ctrl=user`).
    User,
}

/// Which cost model shape applies.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Model {
    /// Kernel-chosen (`model=auto`).
    Auto,
    /// Linear coefficients (`model=linear`).
    Linear,
}

/// One `io.cost.model` line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IoCostModel {
    /// Device major number.
    pub major: u32,
    /// Device minor number.
    pub minor: u32,
    /// Coefficient source.
    pub ctrl: Ctrl,
    /// Model shape.
    pub model: Model,
    /// Read bytes/sec coefficient.
    pub rbps: u64,
    /// Read sequential IOPS coefficient.
    pub rseqiops: u64,
    /// Read random IOPS coefficient.
    pub rrandiops: u64,
    /// Write bytes/sec coefficient.
    pub wbps: u64,
    /// Write sequential IOPS coefficient.
    pub wseqiops: u64,
    /// Write random IOPS coefficient.
    pub wrandiops: u64,
}

fn parse_u64(text: &str) -> Option<u64> {
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

/// Parse one `io.cost.model` line. Unknown keys, missing
/// coefficients under `ctrl=user model=linear`, and zero
/// coefficients (which would make IO free) all refuse; under
/// `ctrl=auto` the coefficients may be omitted and read as 0.
pub fn parse_model_line(line: &str) -> Option<IoCostModel> {
    let mut fields = line.split_whitespace();
    let dev = fields.next()?;
    let (major, minor) = dev.split_once(':')?;
    let mut m = IoCostModel {
        major: u32::try_from(parse_u64(major)?).ok()?,
        minor: u32::try_from(parse_u64(minor)?).ok()?,
        ctrl: Ctrl::Auto,
        model: Model::Auto,
        rbps: 0,
        rseqiops: 0,
        rrandiops: 0,
        wbps: 0,
        wseqiops: 0,
        wrandiops: 0,
    };
    let mut seen_coeff = [false; 6];
    for field in fields {
        let (key, value) = field.split_once('=')?;
        match key {
            "ctrl" => {
                m.ctrl = match value {
                    "auto" => Ctrl::Auto,
                    "user" => Ctrl::User,
                    _ => return None,
                }
            }
            "model" => {
                m.model = match value {
                    "auto" => Model::Auto,
                    "linear" => Model::Linear,
                    _ => return None,
                }
            }
            "rbps" | "rseqiops" | "rrandiops" | "wbps" | "wseqiops" | "wrandiops" => {
                let v = parse_u64(value)?;
                if v == 0 {
                    return None;
                }
                let (slot, seen) = match key {
                    "rbps" => (&mut m.rbps, 0),
                    "rseqiops" => (&mut m.rseqiops, 1),
                    "rrandiops" => (&mut m.rrandiops, 2),
                    "wbps" => (&mut m.wbps, 3),
                    "wseqiops" => (&mut m.wseqiops, 4),
                    _ => (&mut m.wrandiops, 5),
                };
                *slot = v;
                seen_coeff[seen] = true;
            }
            _ => return None,
        }
    }
    if m.ctrl == Ctrl::User && m.model == Model::Linear && !seen_coeff.iter().all(|s| *s) {
        return None;
    }
    Some(m)
}

/// Render the line in Linux's field order for the sysfs show.
pub fn render_model_line(m: &IoCostModel) -> String {
    let ctrl = match m.ctrl {
        Ctrl::Auto => "auto",
        Ctrl::User => "user",
    };
    let model = match m.model {
        Model::Auto => "auto",
        Model::Linear => "linear",
    };
    alloc::format!(
        "{}:{} ctrl={} model={} rbps={} rseqiops={} rrandiops={} wbps={} wseqiops={} wrandiops={}",
        m.major,
        m.minor,
        ctrl,
        model,
        m.rbps,
        m.rseqiops,
        m.rrandiops,
        m.wbps,
        m.wseqiops,
        m.wrandiops
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const LINE: &str = "8:0 ctrl=user model=linear rbps=100000000 rseqiops=10000 \
                        rrandiops=5000 wbps=50000000 wseqiops=8000 wrandiops=4000";

    #[test]
    fn parse_and_render_round_trip() {
        let m = parse_model_line(LINE).expect("valid");
        assert_eq!((m.major, m.minor), (8, 0));
        assert_eq!(m.ctrl, Ctrl::User);
        assert_eq!(
            render_model_line(&m),
            "8:0 ctrl=user model=linear rbps=100000000 rseqiops=10000 rrandiops=5000 wbps=50000000 wseqiops=8000 wrandiops=4000"
        );
    }

    #[test]
    fn auto_line_may_omit_coefficients() {
        let m = parse_model_line("259:0 ctrl=auto model=auto").expect("valid");
        assert_eq!(m.rbps, 0);
    }

    #[test]
    fn invalid_lines_refused() {
        // Missing a coefficient under ctrl=user model=linear.
        assert!(parse_model_line("8:0 ctrl=user model=linear rbps=1").is_none());
        // Zero coefficient would make IO free.
        assert!(parse_model_line(
            "8:0 ctrl=user model=linear rbps=0 rseqiops=1 rrandiops=1 wbps=1 wseqiops=1 wrandiops=1"
        )
        .is_none());
        assert!(parse_model_line("8:0 ctrl=bogus").is_none());
        assert!(parse_model_line("8:0 wat=1").is_none());
        assert!(parse_model_line("no-device ctrl=auto").is_none());
    }
}

// ── kernel smoke ─────────────────────────────────────────────────
#[cfg(any(test, feature = "kernel-test"))]
mod kernel_smoke {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_io_cost_model() -> TestResult {
        let line = "8:0 ctrl=user model=linear rbps=10 rseqiops=10 rrandiops=10 \
                    wbps=10 wseqiops=10 wrandiops=10";
        match parse_model_line(line) {
            Some(m) if m.major == 8 && m.wrandiops == 10 => TestResult::Pass,
            _ => TestResult::Fail("io.cost.model parse wrong"),
        }
    }
    kernel_test_in!("filesystem/cgroup", smoke_io_cost_model);
}
