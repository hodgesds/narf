// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2001, 2002, 2003, 2004 Rusty Russell
// Linux sources for portions of this file:
// - kernel/cpu.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.1-rc5/kernel/cpu.c
//   Original authors: Rusty Russell
// Modified for NARF, 2026-12-08.

//! `mitigations=`: Linux's one switch over the CPU vulnerability
//! mitigations (`kernel/cpu.c`: `mitigations_parse_cmdline`,
//! `cpu_mitigations_off`, `cpu_mitigations_auto_nosmt`,
//! `cpu_attack_vector_mitigated`).
//!
//! The parameter takes one of three global options, `off`, `auto` and
//! `auto,nosmt`, and after it, where the architecture has attack-vector
//! controls, a comma-separated list of vectors to leave unmitigated:
//!
//! ```text
//! mitigations=off
//! mitigations=auto,nosmt
//! mitigations=auto,no_user_user,no_cross_thread
//! ```
//!
//! This module holds the selection. What each mitigation makes of it is the
//! architecture's business: on x86_64, `x86_64::spec_ctrl` selects the
//! Spectre v2 baseline and the Speculative Store Bypass default from it, and
//! `x86_64::guest_spec` the barriers around guest entry and exit.

use core::fmt;
use core::sync::atomic::{AtomicU8, Ordering};

/// Linux `enum cpu_mitigations`: the global option.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum CpuMitigations {
    /// `mitigations=off`.
    Off = 0,
    /// `mitigations=auto`, and the default.
    Auto = 1,
    /// `mitigations=auto,nosmt`.
    AutoNosmt = 2,
}

/// Linux `enum cpu_attack_vectors`: who attacks whom.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum AttackVector {
    /// `CPU_MITIGATE_USER_KERNEL`: a task against the kernel.
    UserKernel = 0,
    /// `CPU_MITIGATE_USER_USER`: a task against another task.
    UserUser = 1,
    /// `CPU_MITIGATE_GUEST_HOST`: a guest against its host.
    GuestHost = 2,
    /// `CPU_MITIGATE_GUEST_GUEST`: a guest against another guest.
    GuestGuest = 3,
}

/// Linux `enum smt_mitigations`: what to do about attacks across the
/// threads of one core.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum SmtMitigations {
    /// No cross-thread mitigation (`mitigations=off`, `no_cross_thread`).
    Off = 0,
    /// Cross-thread mitigations that do not need SMT disabled.
    Auto = 1,
    /// Disable SMT where a mitigation needs that (`auto,nosmt`).
    On = 2,
}

/// Whether this architecture has attack-vector controls: Linux
/// `CONFIG_ARCH_HAS_CPU_ATTACK_VECTORS`, which only x86 selects. Elsewhere
/// anything after the global option is unsupported.
pub const ARCH_HAS_ATTACK_VECTORS: bool = cfg!(target_arch = "x86_64");

/// Whether this architecture runs guests (Linux `CONFIG_KVM`): the vectors
/// from a guest are mitigated by default only where there can be one.
const HOSTS_GUESTS: bool = cfg!(target_arch = "x86_64");

/// What a `mitigations=` value held that could not be used. Linux logs
/// both at `pr_crit`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Unsupported<'a> {
    /// The value does not start with a global option, or is followed by
    /// something other than a list of vectors: `Unsupported mitigations=%s,
    /// system may still be vulnerable`. A global option the value did start
    /// with has been applied.
    Value(&'a str),
    /// An unknown entry in the list of vectors: `Unsupported mitigations
    /// options %s`. The entries before it have been applied, the ones after
    /// it have not.
    Option(&'a str),
}

impl fmt::Display for Unsupported<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Value(value) => write!(
                f,
                "Unsupported mitigations={value}, system may still be vulnerable"
            ),
            Self::Option(option) => write!(f, "Unsupported mitigations options {option}"),
        }
    }
}

/// The system's mitigation selection: Linux's `cpu_mitigations`,
/// `attack_vectors[]` and `smt_mitigations`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Mitigations {
    global: CpuMitigations,
    /// One bit per [`AttackVector`]: the vector is mitigated.
    vectors: u8,
    smt: SmtMitigations,
}

const GLOBAL_SHIFT: u8 = 4;
const SMT_SHIFT: u8 = 6;

impl Mitigations {
    /// Linux's defaults: `auto`, the user-to-kernel and user-to-user vectors
    /// mitigated, and the two guest vectors on x86_64, where NARF runs
    /// guests (Linux: when built with KVM); SMT mitigations `auto`.
    pub const DEFAULT: Self = Self {
        global: CpuMitigations::Auto,
        vectors: (1 << AttackVector::UserKernel as u8)
            | (1 << AttackVector::UserUser as u8)
            | ((HOSTS_GUESTS as u8) << AttackVector::GuestHost as u8)
            | ((HOSTS_GUESTS as u8) << AttackVector::GuestGuest as u8),
        smt: SmtMitigations::Auto,
    };

    /// Linux `mitigations_parse_cmdline` for one `mitigations=<arg>`, on top
    /// of what earlier ones left. `attack_vectors` is
    /// [`ARCH_HAS_ATTACK_VECTORS`], a parameter so that both answers can be
    /// tested on either architecture.
    ///
    /// As on Linux, a later `mitigations=auto` does not undo an earlier
    /// `mitigations=off`: the vectors stay cleared.
    pub fn apply<'a>(&mut self, arg: &'a str, attack_vectors: bool) -> Result<(), Unsupported<'a>> {
        // `mitigations_parse_global_opt`: the first pattern `arg` starts
        // with. The order matters, `auto,nosmt` before `auto`.
        let mut rest = arg;
        for (pattern, global) in [
            ("auto,nosmt", CpuMitigations::AutoNosmt),
            ("auto", CpuMitigations::Auto),
            ("off", CpuMitigations::Off),
        ] {
            if let Some(tail) = arg.strip_prefix(pattern) {
                self.global = global;
                rest = tail;
                break;
            }
        }
        if self.off() {
            self.vectors = 0;
            self.smt = SmtMitigations::Off;
        } else if self.auto_nosmt() {
            self.smt = SmtMitigations::On;
        }
        if rest.is_empty() {
            return Ok(());
        }
        // Attack vector controls may come after the ','.
        let Some(options) = rest.strip_prefix(',').filter(|_| attack_vectors) else {
            return Err(Unsupported::Value(arg));
        };
        for option in options.split(',') {
            match option {
                "no_user_kernel" => self.clear(AttackVector::UserKernel),
                "no_user_user" => self.clear(AttackVector::UserUser),
                "no_guest_host" => self.clear(AttackVector::GuestHost),
                "no_guest_guest" => self.clear(AttackVector::GuestGuest),
                "no_cross_thread" => self.smt = SmtMitigations::Off,
                other => return Err(Unsupported::Option(other)),
            }
        }
        Ok(())
    }

    fn clear(&mut self, vector: AttackVector) {
        self.vectors &= !(1 << vector as u8);
    }

    /// The global option.
    #[must_use]
    pub const fn global(self) -> CpuMitigations {
        self.global
    }

    /// Linux `smt_mitigations`.
    #[must_use]
    pub const fn smt(self) -> SmtMitigations {
        self.smt
    }

    /// Linux `cpu_mitigations_off`.
    #[must_use]
    pub const fn off(self) -> bool {
        matches!(self.global, CpuMitigations::Off)
    }

    /// Linux `cpu_mitigations_auto_nosmt`.
    #[must_use]
    pub const fn auto_nosmt(self) -> bool {
        matches!(self.global, CpuMitigations::AutoNosmt)
    }

    /// Linux `cpu_attack_vector_mitigated`.
    #[must_use]
    pub const fn attack_vector_mitigated(self, vector: AttackVector) -> bool {
        self.vectors & (1 << vector as u8) != 0
    }

    const fn pack(self) -> u8 {
        self.vectors | ((self.global as u8) << GLOBAL_SHIFT) | ((self.smt as u8) << SMT_SHIFT)
    }

    const fn unpack(packed: u8) -> Self {
        Self {
            global: match (packed >> GLOBAL_SHIFT) & 0b11 {
                0 => CpuMitigations::Off,
                2 => CpuMitigations::AutoNosmt,
                _ => CpuMitigations::Auto,
            },
            vectors: packed & ((1 << GLOBAL_SHIFT) - 1),
            smt: match packed >> SMT_SHIFT {
                0 => SmtMitigations::Off,
                2 => SmtMitigations::On,
                _ => SmtMitigations::Auto,
            },
        }
    }
}

impl Default for Mitigations {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// Linux `cpu_print_attack_vectors`: the boot log line, without its newline.
impl fmt::Display for Mitigations {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Enabled attack vectors: ")?;
        for (vector, name) in [
            (AttackVector::UserKernel, "user_kernel, "),
            (AttackVector::UserUser, "user_user, "),
            (AttackVector::GuestHost, "guest_host, "),
            (AttackVector::GuestGuest, "guest_guest, "),
        ] {
            if self.attack_vector_mitigated(vector) {
                f.write_str(name)?;
            }
        }
        f.write_str("SMT mitigations: ")?;
        f.write_str(match self.smt {
            SmtMitigations::Off => "off",
            SmtMitigations::Auto => "auto",
            SmtMitigations::On => "on",
        })
    }
}

/// Read every `mitigations=` from the kernel command line's
/// whitespace-separated `tokens`, in order, as Linux's early parameter is
/// called once per occurrence. `unsupported` is told about each value that
/// could not be used in full. Parsing stops at a standalone `--`: what
/// follows belongs to init. A bare `mitigations` with no value is ignored.
pub fn parse_cmdline<'a>(
    tokens: impl Iterator<Item = &'a str>,
    attack_vectors: bool,
    mut unsupported: impl FnMut(Unsupported<'a>),
) -> Mitigations {
    let mut mitigations = Mitigations::DEFAULT;
    for token in tokens {
        if token == "--" {
            break;
        }
        if let Some(arg) = token.strip_prefix("mitigations=") {
            if let Err(what) = mitigations.apply(arg, attack_vectors) {
                unsupported(what);
            }
        }
    }
    mitigations
}

/// The selection, packed. Written once at boot, before any CPU selects or
/// applies a mitigation (Linux's are `__ro_after_init`).
static SELECTED: AtomicU8 = AtomicU8::new(Mitigations::DEFAULT.pack());

/// Record the system's selection. The boot CPU calls it once, before it
/// selects any mitigation.
pub fn select(mitigations: Mitigations) {
    SELECTED.store(mitigations.pack(), Ordering::Release);
}

/// The system's selection; Linux's defaults if none was recorded.
#[must_use]
pub fn selected() -> Mitigations {
    Mitigations::unpack(SELECTED.load(Ordering::Acquire))
}

/// `mitigations=off`.
#[must_use]
pub fn cpu_mitigations_off() -> bool {
    selected().off()
}

/// `mitigations=auto,nosmt`.
#[must_use]
pub fn cpu_mitigations_auto_nosmt() -> bool {
    selected().auto_nosmt()
}

/// Whether the system mitigates `vector`.
#[must_use]
pub fn cpu_attack_vector_mitigated(vector: AttackVector) -> bool {
    selected().attack_vector_mitigated(vector)
}

/// Test hook: replace the system's selection and return the previous one.
/// Reselects nothing: a mitigation already selected from the old value
/// keeps its mode.
#[doc(hidden)]
pub fn __select_for_test(mitigations: Mitigations) -> Mitigations {
    let previous = selected();
    select(mitigations);
    previous
}
