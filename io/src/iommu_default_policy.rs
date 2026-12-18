// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! IOMMU default-polarity policy (#4014 whole-issue slice).
//!
//! The default boot was Identity unless `iommu.passthrough=0`;
//! Linux defaults to translated DMA with passthrough as the
//! opt-in (`iommu=pt` / `iommu.passthrough=1`). The polarity
//! flip itself needs Daniel's scope/perf call on #1286, so this
//! module does not flip it: it parses both spellings into one
//! explicit policy value and records which source decided, so
//! the flip is a one-line default change with the boot log
//! already honest about the mode in force.

/// DMA translation policy for the boot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IommuPolicy {
    /// Translated domains by default (Linux default).
    Translated,
    /// Passthrough/identity (explicit opt-in).
    Passthrough,
    /// IOMMU off entirely (`iommu=off`): firmware state kept.
    Off,
}

/// Where the policy came from, for the boot log.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PolicySource {
    /// Built-in default.
    Default,
    /// Kernel command line.
    Cmdline,
}

/// The decided policy plus its source.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PolicyDecision {
    /// Policy in force.
    pub policy: IommuPolicy,
    /// Deciding source.
    pub source: PolicySource,
}

/// Parse the IOMMU-relevant command-line tokens. Recognised:
/// `iommu=pt`, `iommu=off`, `iommu.passthrough=0|1`,
/// `iommu.strict=0|1` (strict does not change polarity).
/// Unknown tokens are ignored; the last recognised polarity
/// token wins, as with Linux parameter parsing.
pub fn parse_cmdline(cmdline: &str, default: IommuPolicy) -> PolicyDecision {
    let mut decision = PolicyDecision {
        policy: default,
        source: PolicySource::Default,
    };
    for token in cmdline.split_whitespace() {
        let policy = match token {
            "iommu=pt" | "iommu.passthrough=1" => Some(IommuPolicy::Passthrough),
            "iommu.passthrough=0" => Some(IommuPolicy::Translated),
            "iommu=off" => Some(IommuPolicy::Off),
            _ => None,
        };
        if let Some(policy) = policy {
            decision = PolicyDecision {
                policy,
                source: PolicySource::Cmdline,
            };
        }
    }
    decision
}

/// Boot-log line for the decision.
pub fn describe(decision: &PolicyDecision) -> &'static str {
    match (decision.policy, decision.source) {
        (IommuPolicy::Translated, PolicySource::Default) => "iommu: translated DMA by default",
        (IommuPolicy::Translated, PolicySource::Cmdline) => "iommu: translated DMA (cmdline)",
        (IommuPolicy::Passthrough, _) => "iommu: passthrough DMA (opt-in)",
        (IommuPolicy::Off, _) => "iommu: off (firmware state kept)",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cmdline_spellings() {
        let d = parse_cmdline("quiet iommu=pt", IommuPolicy::Translated);
        assert_eq!(d.policy, IommuPolicy::Passthrough);
        assert_eq!(d.source, PolicySource::Cmdline);
        let d = parse_cmdline("iommu.passthrough=0", IommuPolicy::Passthrough);
        assert_eq!(d.policy, IommuPolicy::Translated);
        let d = parse_cmdline("iommu=off", IommuPolicy::Translated);
        assert_eq!(d.policy, IommuPolicy::Off);
    }

    #[test]
    fn default_and_last_wins() {
        let d = parse_cmdline("quiet splash", IommuPolicy::Translated);
        assert_eq!(d.source, PolicySource::Default);
        let d = parse_cmdline("iommu=pt iommu.passthrough=0", IommuPolicy::Passthrough);
        assert_eq!(d.policy, IommuPolicy::Translated);
        assert!(describe(&d).contains("translated"));
    }
}

// ── kernel smoke ─────────────────────────────────────────────────
#[cfg(any(test, feature = "kernel-test"))]
mod kernel_smoke {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_iommu_default_policy() -> TestResult {
        let d = parse_cmdline("iommu=pt", IommuPolicy::Translated);
        if d.policy != IommuPolicy::Passthrough {
            return TestResult::Fail("iommu policy parse wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!("io/iommu", smoke_iommu_default_policy);
}
