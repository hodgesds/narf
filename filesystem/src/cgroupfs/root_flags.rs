// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! cgroup2 mount options and namespace delegation.
//!
//! Linux `kernel/cgroup/cgroup.c`: the options of a `cgroup2` mount
//! (`cgroup2_fs_parameters`) are flags of the one default hierarchy
//! (`cgrp_dfl_root.flags`). A mount or remount from the initial cgroup
//! namespace sets them to exactly what it names (`apply_cgroup_root_flags`);
//! one from inside a cgroup namespace changes nothing. Every mount shows
//! them (`cgroup_show_options`), and `/sys/kernel/cgroup/features` lists the
//! ones the kernel accepts.
//!
//! Accepted here:
//!
//! - `nsdelegate`: cgroup namespaces are delegation boundaries. Inside a
//!   namespace, writes to the namespace root's files are `EPERM` except for
//!   the delegatable ones (`cgroup_file_write`), and `cgroup.procs` /
//!   `cgroup.threads` refuse to move a process from or to a cgroup outside
//!   the writer's namespace with `ENOENT` (`cgroup_procs_write_permission`).
//! - `favordynmods`: a move of a process keeps out the forks and execs of that
//!   process instead of everybody's, for one more lock in each of these
//!   (`cgroup_favor_dynmods`, see `threadgroup.rs`). Taking the option back clears
//!   the flag, and the locks stay as they are, which is logged. `cgroup_favordynmods=`
//!   on the kernel command line sets it for every mount.
//! - `memory_recursiveprot`: recursive `memory.min` / `memory.low`
//!   protection. LINUX-GAP: NARF stores those protections but does not act
//!   on them (no per-cgroup reclaim, see `memory.rs`), so the flag is
//!   recorded and shown with nothing to change.
//!
//! Not accepted (`EINVAL`, as an unknown parameter): `memory_localevents`,
//! `pids_localevents` and `memory_hugetlb_accounting`, which would change
//! event-counter scopes and hugetlb charging that NARF does not implement.

use alloc::string::String;
use alloc::sync::Arc;
use core::sync::atomic::{AtomicU32, Ordering};

use super::{caller_pid, cgroup_namespace_of, initial_cgroup_namespace, Cgroup, CgroupNamespace};
use crate::FsError;

/// `CGRP_ROOT_NS_DELEGATE`.
pub const NS_DELEGATE: u32 = 1 << 0;
/// `CGRP_ROOT_FAVOR_DYNMODS`.
pub const FAVOR_DYNMODS: u32 = 1 << 1;
/// `CGRP_ROOT_MEMORY_RECURSIVE_PROT`.
pub const MEMORY_RECURSIVE_PROT: u32 = 1 << 2;

/// The accepted options in `cgroup_show_options` order.
const OPTIONS: &[(&str, u32)] = &[
    ("nsdelegate", NS_DELEGATE),
    ("favordynmods", FAVOR_DYNMODS),
    ("memory_recursiveprot", MEMORY_RECURSIVE_PROT),
];

/// `cgrp_dfl_root.flags` (the mount-option part).
static ROOT_FLAGS: AtomicU32 = AtomicU32::new(0);

/// The default hierarchy's mount-option flags.
pub fn flags() -> u32 {
    ROOT_FLAGS.load(Ordering::Acquire)
}

/// `cgroup2_parse_param` over a whole option string. An unknown option, or
/// a value given to one of these flags, is `EINVAL` (`fs_parse`).
pub fn parse(options: &str) -> Result<u32, FsError> {
    let mut flags = 0;
    for opt in options.split(',').filter(|o| !o.is_empty()) {
        let (_, bit) = OPTIONS
            .iter()
            .find(|(name, _)| *name == opt)
            .ok_or(FsError::InvalidData)?;
        flags |= bit;
    }
    Ok(flags)
}

/// Whether the task doing this mount / write is in the initial cgroup
/// namespace (`current->nsproxy->cgroup_ns == &init_cgroup_ns`). A kernel
/// caller with no task is.
fn caller_in_initial_ns() -> bool {
    caller_pid()
        .is_none_or(|pid| Arc::ptr_eq(&cgroup_namespace_of(pid), &initial_cgroup_namespace()))
}

/// `cgroup_favordynmods=<bool>` on the kernel command line `args`
/// (`have_favordynmods`): what every mount and remount begins with. The last one
/// that is a boolean counts.
fn favored_at_boot(args: &narf_boot::KernelCmdline<'_>) -> u32 {
    let favored = (args.values("cgroup_favordynmods"))
        .filter_map(|value| crate::sysfs::kstrtobool(value.as_bytes()).ok())
        .last();
    if favored == Some(true) {
        FAVOR_DYNMODS
    } else {
        0
    }
}

/// `apply_cgroup_root_flags`: a mount or remount from the initial cgroup
/// namespace replaces the flags; from any other namespace it changes
/// nothing.
pub fn apply(flags: u32) {
    if caller_in_initial_ns() {
        let flags = flags | favored_at_boot(&narf_boot::args());
        let before = ROOT_FLAGS.swap(flags, Ordering::AcqRel);
        let favor = |flags: u32| flags & FAVOR_DYNMODS != 0;
        if favor(flags) != favor(before) {
            super::threadgroup::favor_dynmods(favor(flags));
        }
    }
}

/// `cgroup_show_options`: `,`-prefixed, in Linux's order.
pub fn show_options() -> String {
    let flags = flags();
    let mut out = String::new();
    for (name, bit) in OPTIONS {
        if flags & bit != 0 {
            out.push(',');
            out.push_str(name);
        }
    }
    out
}

/// `/sys/kernel/cgroup/features` (`features_show`), limited to the options
/// [`parse`] accepts.
pub fn features() -> String {
    let mut out = String::new();
    for (name, _) in OPTIONS {
        out.push_str(name);
        out.push('\n');
    }
    out
}

/// The files marked `CFTYPE_NS_DELEGATABLE`: the core ones, then each
/// built-in controller's (`delegate_show` order).
const DELEGATABLE: &[&str] = &[
    "cgroup.procs",
    "cgroup.threads",
    "cgroup.subtree_control",
    #[cfg(feature = "cgroup-memory")]
    "memory.oom.group",
    #[cfg(feature = "cgroup-memory")]
    "memory.reclaim",
];

/// `/sys/kernel/cgroup/delegate` (`delegate_show`): one file per line.
pub fn delegate() -> String {
    let mut out = String::new();
    for name in DELEGATABLE {
        out.push_str(name);
        out.push('\n');
    }
    out
}

fn is_descendant(cg: &Arc<Cgroup>, ancestor: &Arc<Cgroup>) -> bool {
    let mut cur = Some(cg.clone());
    while let Some(c) = cur {
        if Arc::ptr_eq(&c, ancestor) {
            return true;
        }
        cur = c.parent.clone();
    }
    false
}

/// `cgroup_file_write`'s delegation check: with `nsdelegate`, a file opened
/// inside the cgroup namespace `ns` is writable only if it is not one of the
/// namespace root's, or is a delegatable one. `None` is the kernel itself.
pub(super) fn check_file_write(
    ns: Option<&Arc<CgroupNamespace>>,
    cg: &Arc<Cgroup>,
    file: &str,
) -> Result<(), FsError> {
    if flags() & NS_DELEGATE == 0 || DELEGATABLE.contains(&file) {
        return Ok(());
    }
    let Some(ns) = ns else {
        return Ok(());
    };
    if !Arc::ptr_eq(ns, &initial_cgroup_namespace()) && Arc::ptr_eq(&ns.root, cg) {
        return Err(FsError::OperationNotPermitted);
    }
    Ok(())
}

/// `cgroup_procs_write_permission`'s delegation check: with `nsdelegate`,
/// both the source and the destination cgroup must be visible in the cgroup
/// namespace `ns`, else `ENOENT`. `None` is the kernel itself.
pub(super) fn check_migration(
    ns: Option<&Arc<CgroupNamespace>>,
    src: &Arc<Cgroup>,
    dst: &Arc<Cgroup>,
) -> Result<(), FsError> {
    if flags() & NS_DELEGATE == 0 {
        return Ok(());
    }
    let Some(ns) = ns else {
        return Ok(());
    };
    if !is_descendant(src, &ns.root) || !is_descendant(dst, &ns.root) {
        return Err(FsError::NotFound);
    }
    Ok(())
}

/// Test-only: set the flags directly (`apply` from the initial namespace).
#[doc(hidden)]
pub fn __set_flags_for_test(flags: u32) -> u32 {
    ROOT_FLAGS.swap(flags, Ordering::AcqRel)
}

fn smoke_cgroup2_root_flags() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    if parse("") != Ok(0)
        || parse("nsdelegate,memory_recursiveprot") != Ok(NS_DELEGATE | MEMORY_RECURSIVE_PROT)
        || parse("nsdelegate,,favordynmods") != Ok(NS_DELEGATE | FAVOR_DYNMODS)
    {
        return TestResult::Fail("an accepted cgroup2 option did not parse");
    }
    if parse("memory_localevents") != Err(FsError::InvalidData)
        || parse("nsdelegate=1") != Err(FsError::InvalidData)
        || parse("none,name=systemd") != Err(FsError::InvalidData)
    {
        return TestResult::Fail("an unknown cgroup2 option was accepted");
    }
    let saved = __set_flags_for_test(MEMORY_RECURSIVE_PROT | NS_DELEGATE);
    let shown = show_options();
    __set_flags_for_test(saved);
    if shown != ",nsdelegate,memory_recursiveprot" {
        return TestResult::Fail("cgroup_show_options order or spelling differs");
    }
    let at_boot = |line| favored_at_boot(&narf_boot::KernelCmdline::new(line));
    if at_boot("quiet cgroup_favordynmods=on") != FAVOR_DYNMODS
        || at_boot("cgroup_favordynmods=1 cgroup_favordynmods=maybe") != FAVOR_DYNMODS
        || at_boot("cgroup_favordynmods=true cgroup_favordynmods=0") != 0
        || at_boot("quiet") != 0
    {
        return TestResult::Fail("cgroup_favordynmods= is not the default of a mount");
    }
    if features() != "nsdelegate\nfavordynmods\nmemory_recursiveprot\n"
        || !delegate().starts_with("cgroup.procs\ncgroup.threads\ncgroup.subtree_control\n")
    {
        return TestResult::Fail("/sys/kernel/cgroup/{features,delegate} text differs");
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!("filesystem/cgroup/root_flags", smoke_cgroup2_root_flags);

/// `nsdelegate` makes a cgroup namespace a delegation boundary: inside it,
/// only the delegatable files of the namespace root are writable, and
/// processes cannot be moved across its edge; outside it, and with the flag
/// off, nothing changes.
fn smoke_cgroup2_nsdelegate_boundary() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    let host = super::root();
    let nsroot = Cgroup::new_child(String::from("t_nsdelegate"), host.clone(), (0, 0));
    let inner = Cgroup::new_child(String::from("t_nsdelegate_inner"), nsroot.clone(), (0, 0));
    let (inside, outside) = (
        CgroupNamespace::new(nsroot.clone()),
        initial_cgroup_namespace(),
    );
    let saved = __set_flags_for_test(NS_DELEGATE);
    let r = (|| {
        let (w, outside) = (Some(&inside), Some(&outside));
        if check_file_write(w, &nsroot, "cgroup.max.depth") != Err(FsError::OperationNotPermitted)
            || check_file_write(w, &nsroot, "memory.max") != Err(FsError::OperationNotPermitted)
        {
            return Err("a non-delegatable file of the namespace root was writable inside it");
        }
        if check_file_write(w, &nsroot, "cgroup.procs").is_err()
            || check_file_write(w, &nsroot, "cgroup.subtree_control").is_err()
            || check_file_write(w, &inner, "cgroup.max.depth").is_err()
            || check_file_write(outside, &nsroot, "cgroup.max.depth").is_err()
        {
            return Err("a delegatable, descendant or outside write was refused");
        }
        if check_migration(w, &inner, &host) != Err(FsError::NotFound)
            || check_migration(w, &host, &inner) != Err(FsError::NotFound)
        {
            return Err("a migration across the namespace edge was not ENOENT");
        }
        if check_migration(w, &inner, &nsroot).is_err()
            || check_migration(outside, &inner, &host).is_err()
        {
            return Err("a migration inside the namespace, or from outside it, was refused");
        }
        __set_flags_for_test(0);
        if check_file_write(w, &nsroot, "cgroup.max.depth").is_err()
            || check_migration(w, &inner, &host).is_err()
        {
            return Err("delegation boundaries applied without nsdelegate");
        }
        Ok(())
    })();
    __set_flags_for_test(saved);
    match r {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
narf_kernel_test::kernel_test_in!(
    "filesystem/cgroup/root_flags",
    smoke_cgroup2_nsdelegate_boundary
);
