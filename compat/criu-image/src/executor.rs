//! CRIU slice-1 executor core — all-or-nothing plan execution
//! (#4157, remainder of #4054 slice 1).
//!
//! [`crate::restore::plan_single_static`] decides *whether* an
//! image is the slice-1 shape and returns an ordered
//! [`RestorePlan`]; the mm/core and pagemap decoders validate
//! *what* would be mapped and populated. This module is the
//! sequencing contract between that plan and the OS seams
//! that do the work (fork a stopped child, install stdio,
//! map VMAs, populate pages, install signals, restorer blob
//! + sigreturn). Those seams are the next sub-slice; they
//! plug in behind [`RestoreBackend`] without changing the
//! contract enforced here:
//!
//! - the plan is re-validated before any backend call, so a
//!   malformed plan (resume not last, a step missing or
//!   duplicated, stdio steps disagreeing with the plan's fd
//!   list) touches nothing — not even a fork;
//! - steps run strictly in plan order, each exactly once;
//! - resume is the last step and runs only after every
//!   earlier step succeeded — a partially restored child is
//!   never made runnable;
//! - any step failure after the fork kills the child exactly
//!   once and reports the failing step; a fork failure kills
//!   nothing (there is no child to kill). No partial tree is
//!   ever left running, which is the #4054 validation rule
//!   this slice exists to make structural rather than
//!   per-call-site.
//!
//! Refusals by name (GPU/device fds, io_uring rings, BPF
//! maps, connected TCP) stay upstream in the plan gate: by
//! the time a plan reaches the executor those images have
//! already refused, and the executor has no path that could
//! resurrect them.

use core::fmt;

use crate::restore::{RestorePlan, RestoreStep};
use crate::FdType;

/// The OS seams a slice-1 restore needs, in plan order. The
/// production backend (next sub-slice) forks a stopped child
/// with the caller's own creds, recreates stdio, maps the
/// validated VMAs, populates the validated pages, installs
/// signal state, and finally hands the child to the restorer
/// blob, which installs regs/TLS/FPU and `sigreturn`s into
/// the checkpointed RIP. `kill_child` must reap the stopped
/// child; it is called at most once, and only after a
/// successful fork.
pub trait RestoreBackend {
    type Error;

    fn fork_stopped_child(&mut self, plan: &RestorePlan) -> Result<(), Self::Error>;
    fn install_stdio(&mut self, fd: u32, fd_type: FdType) -> Result<(), Self::Error>;
    fn map_vmas(&mut self, plan: &RestorePlan) -> Result<(), Self::Error>;
    fn populate_pages(&mut self, plan: &RestorePlan) -> Result<(), Self::Error>;
    fn install_signals(&mut self, plan: &RestorePlan) -> Result<(), Self::Error>;
    fn resume_at_saved_rip(&mut self, plan: &RestorePlan) -> Result<(), Self::Error>;
    fn kill_child(&mut self);
}

/// Why a plan was refused before execution. A plan produced
/// by `plan_single_static` never triggers these; they exist
/// so a hand-built or future multi-slice plan cannot smuggle
/// a different execution shape past the executor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MalformedPlan {
    /// No steps at all.
    Empty,
    /// First step is not the fork.
    NoForkFirst,
    /// Last step is not the resume, or resume appears
    /// anywhere else as well.
    ResumeNotLastOnly,
    /// A required middle step is missing, duplicated, or
    /// out of order (named).
    MiddleSteps(&'static str),
    /// `InstallStdio` steps do not match the plan's stdio
    /// list exactly (fd, type, and order).
    StdioMismatch,
}

impl fmt::Display for MalformedPlan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => write!(f, "restore plan has no steps"),
            Self::NoForkFirst => write!(f, "restore plan does not fork first"),
            Self::ResumeNotLastOnly => {
                write!(f, "resume must be the last step and appear once")
            }
            Self::MiddleSteps(what) => write!(f, "restore plan middle steps: {what}"),
            Self::StdioMismatch => {
                write!(f, "stdio steps disagree with the plan fd list")
            }
        }
    }
}

/// Execution failure: either the plan was malformed (nothing
/// was touched) or a named step failed (the child, if
/// forked, has already been killed).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExecError<E> {
    Malformed(MalformedPlan),
    Step { step: RestoreStep, source: E },
}

impl<E: fmt::Display> fmt::Display for ExecError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Malformed(m) => write!(f, "malformed restore plan: {m}"),
            Self::Step { step, source } => {
                write!(f, "restore step {step:?} failed: {source}")
            }
        }
    }
}

fn validate(plan: &RestorePlan) -> Result<(), MalformedPlan> {
    let steps = &plan.steps;
    if steps.is_empty() {
        return Err(MalformedPlan::Empty);
    }
    if steps.first() != Some(&RestoreStep::ForkStoppedChild) {
        return Err(MalformedPlan::NoForkFirst);
    }
    if steps.last() != Some(&RestoreStep::ResumeAtSavedRip)
        || steps
            .iter()
            .filter(|s| **s == RestoreStep::ResumeAtSavedRip)
            .count()
            != 1
    {
        return Err(MalformedPlan::ResumeNotLastOnly);
    }
    // Middle: InstallStdio* (exactly the plan's stdio list),
    // then MapVmas, PopulatePages, InstallSignals, each
    // once, in that order.
    let middle = &steps[1..steps.len() - 1];
    let mut stdio_steps = middle.iter();
    for entry in &plan.stdio {
        match stdio_steps.next() {
            Some(RestoreStep::InstallStdio { fd, fd_type })
                if *fd == entry.fd && *fd_type == entry.fd_type => {}
            _ => return Err(MalformedPlan::StdioMismatch),
        }
    }
    let rest: &[RestoreStep] = stdio_steps.as_slice();
    let want = [
        RestoreStep::MapVmas,
        RestoreStep::PopulatePages,
        RestoreStep::InstallSignals,
    ];
    if rest != want {
        return Err(MalformedPlan::MiddleSteps(
            "want InstallStdio*, MapVmas, PopulatePages, InstallSignals",
        ));
    }
    Ok(())
}

/// Execute a slice-1 plan against `backend`, all-or-nothing
/// per the module contract.
pub fn execute<B: RestoreBackend>(
    plan: &RestorePlan,
    backend: &mut B,
) -> Result<(), ExecError<B::Error>> {
    validate(plan).map_err(ExecError::Malformed)?;
    let mut forked = false;
    for step in &plan.steps {
        let result = match step {
            RestoreStep::ForkStoppedChild => backend.fork_stopped_child(plan),
            RestoreStep::InstallStdio { fd, fd_type } => backend.install_stdio(*fd, *fd_type),
            RestoreStep::MapVmas => backend.map_vmas(plan),
            RestoreStep::PopulatePages => backend.populate_pages(plan),
            RestoreStep::InstallSignals => backend.install_signals(plan),
            RestoreStep::ResumeAtSavedRip => backend.resume_at_saved_rip(plan),
        };
        match result {
            Ok(()) => {
                if *step == RestoreStep::ForkStoppedChild {
                    forked = true;
                }
            }
            Err(source) => {
                if forked {
                    backend.kill_child();
                }
                return Err(ExecError::Step {
                    step: step.clone(),
                    source,
                });
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::FdinfoEntry;
    use alloc::vec;
    use alloc::vec::Vec;

    fn plan() -> RestorePlan {
        RestorePlan {
            image_pid: 4242,
            image_pgid: 4242,
            image_sid: 4242,
            pid_renumbered: true,
            stdio: vec![
                FdinfoEntry {
                    id: 1,
                    flags: 0,
                    fd_type: FdType::Tty,
                    fd: 0,
                },
                FdinfoEntry {
                    id: 2,
                    flags: 0,
                    fd_type: FdType::Reg,
                    fd: 1,
                },
            ],
            steps: vec![
                RestoreStep::ForkStoppedChild,
                RestoreStep::InstallStdio {
                    fd: 0,
                    fd_type: FdType::Tty,
                },
                RestoreStep::InstallStdio {
                    fd: 1,
                    fd_type: FdType::Reg,
                },
                RestoreStep::MapVmas,
                RestoreStep::PopulatePages,
                RestoreStep::InstallSignals,
                RestoreStep::ResumeAtSavedRip,
            ],
        }
    }

    #[derive(Default)]
    struct Fake {
        calls: Vec<&'static str>,
        fail_at: Option<usize>,
        kills: usize,
    }

    impl Fake {
        fn record(&mut self, name: &'static str) -> Result<(), &'static str> {
            let index = self.calls.len();
            self.calls.push(name);
            if self.fail_at == Some(index) {
                Err("injected failure")
            } else {
                Ok(())
            }
        }
    }

    impl RestoreBackend for Fake {
        type Error = &'static str;
        fn fork_stopped_child(&mut self, _: &RestorePlan) -> Result<(), Self::Error> {
            self.record("fork")
        }
        fn install_stdio(&mut self, _: u32, _: FdType) -> Result<(), Self::Error> {
            self.record("stdio")
        }
        fn map_vmas(&mut self, _: &RestorePlan) -> Result<(), Self::Error> {
            self.record("map")
        }
        fn populate_pages(&mut self, _: &RestorePlan) -> Result<(), Self::Error> {
            self.record("populate")
        }
        fn install_signals(&mut self, _: &RestorePlan) -> Result<(), Self::Error> {
            self.record("signals")
        }
        fn resume_at_saved_rip(&mut self, _: &RestorePlan) -> Result<(), Self::Error> {
            self.record("resume")
        }
        fn kill_child(&mut self) {
            self.kills += 1;
        }
    }

    #[test]
    fn success_runs_every_step_once_in_order_and_never_kills() {
        let mut fake = Fake::default();
        execute(&plan(), &mut fake).unwrap();
        assert_eq!(
            fake.calls,
            ["fork", "stdio", "stdio", "map", "populate", "signals", "resume"]
        );
        assert_eq!(fake.kills, 0);
    }

    #[test]
    fn failure_at_any_step_kills_exactly_once_except_fork() {
        let plan = plan();
        for fail_at in 0..plan.steps.len() {
            let mut fake = Fake {
                fail_at: Some(fail_at),
                ..Fake::default()
            };
            let err = execute(&plan, &mut fake).unwrap_err();
            assert_eq!(
                err,
                ExecError::Step {
                    step: plan.steps[fail_at].clone(),
                    source: "injected failure",
                },
                "fail_at {fail_at}"
            );
            assert_eq!(fake.calls.len(), fail_at + 1, "fail_at {fail_at}");
            // Fork failure: no child exists. Every later
            // failure, resume included: kill exactly once,
            // and resume never runs after an earlier failure.
            assert_eq!(fake.kills, usize::from(fail_at > 0), "fail_at {fail_at}");
            if fail_at < plan.steps.len() - 1 {
                assert!(!fake.calls.contains(&"resume"), "fail_at {fail_at}");
            }
        }
    }

    #[test]
    fn malformed_plans_touch_nothing() {
        let mut cases: Vec<RestorePlan> = Vec::new();
        let mut p = plan();
        p.steps.clear();
        cases.push(p);
        let mut p = plan();
        p.steps.remove(0);
        cases.push(p);
        let mut p = plan();
        p.steps.pop(); // no resume
        cases.push(p);
        let mut p = plan();
        p.steps.swap(3, 6); // resume in the middle
        cases.push(p);
        let mut p = plan();
        p.steps.insert(4, RestoreStep::MapVmas); // duplicated step
        cases.push(p);
        let mut p = plan();
        p.steps.remove(4); // PopulatePages missing
        cases.push(p);
        let mut p = plan();
        p.stdio.pop(); // stdio steps disagree with fd list
        cases.push(p);
        for case in &cases {
            let mut fake = Fake::default();
            assert!(
                matches!(execute(case, &mut fake), Err(ExecError::Malformed(_))),
                "{case:?}"
            );
            assert!(fake.calls.is_empty(), "{case:?}");
            assert_eq!(fake.kills, 0, "{case:?}");
        }
    }
}
