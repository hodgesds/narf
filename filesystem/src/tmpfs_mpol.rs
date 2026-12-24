// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux sources: mm/mempolicy.c (`mpol_parse_str`, `mpol_to_str`),
// mm/shmem.c (`shmem_next_opt`).
//   https://github.com/torvalds/linux/blob/master/mm/mempolicy.c
//   https://github.com/torvalds/linux/blob/master/mm/shmem.c
// Linux kernel credits: see LICENSES.md.

//! The `mpol=` mount option of tmpfs: the memory policy that every new file of
//! the mount starts with.

use alloc::string::String;

use narf_lib::cpumask::CpuMask;
use narf_memory::{
    RangePolicy, FRAME_MAX_NUMA_NODES, MPOL_BIND, MPOL_DEFAULT, MPOL_F_RELATIVE_NODES,
    MPOL_F_STATIC_NODES, MPOL_INTERLEAVE, MPOL_LOCAL, MPOL_PREFERRED, MPOL_PREFERRED_MANY,
    MPOL_WEIGHTED_INTERLEAVE,
};

use crate::FsError;

/// `policy_modes`, by `MPOL_*` value.
const MODES: [&str; 7] = [
    "default",
    "prefer",
    "bind",
    "interleave",
    "local",
    "prefer (many)",
    "weighted interleave",
];

/// A comma that ends an option: one with no digit after it, since the node list
/// of `mpol=` has commas of its own.
fn option_end(options: &str) -> Option<usize> {
    let bytes = options.as_bytes();
    options
        .match_indices(',')
        .map(|(at, _)| at)
        .find(|at| !bytes.get(at + 1).is_some_and(u8::is_ascii_digit))
}

/// `shmem_next_opt`: the options of a tmpfs option string.
pub(crate) fn split_options(options: &str) -> impl Iterator<Item = &str> {
    let mut rest = Some(options);
    core::iter::from_fn(move || {
        let options = rest?;
        let (option, after) = match option_end(options) {
            Some(at) => (&options[..at], Some(&options[at + 1..])),
            None => (options, None),
        };
        rest = after;
        Some(option)
    })
    .filter(|option| !option.is_empty())
}

/// Whether `value` stays one option when it is put into an option string.
pub(crate) fn is_one_option(value: &str) -> bool {
    option_end(value).is_none()
}

/// `mpol_parse_str`: `<mode>[=static|=relative][:<nodes>]`. `None` is `default`,
/// which leaves the pages to the policy of the task that makes them.
pub(crate) fn parse(text: &str) -> Result<Option<RangePolicy>, FsError> {
    let refused = Err(FsError::InvalidData);
    // Each part ends where the other one begins, whichever comes first.
    let (colon, equals) = (text.find(':'), text.find('='));
    let part = |from: usize, other: Option<usize>| {
        let end = other.filter(|&at| at > from).unwrap_or(text.len());
        &text[from + 1..end]
    };
    let list = colon.map(|at| part(at, equals));
    let flags = equals.map(|at| part(at, colon));
    let name = text.split([':', '=']).next().unwrap_or(text);

    let with_memory = narf_memory::online_node_mask();
    let mut nodes = match list.map(|list| CpuMask::parse_list(list, FRAME_MAX_NUMA_NODES)) {
        None => 0,
        Some(Ok(nodes)) if nodes.low_u64() & !with_memory == 0 => nodes.low_u64(),
        Some(_) => return refused,
    };
    let Some(mode) = MODES.iter().position(|known| *known == name) else {
        return refused;
    };
    let mut mode = mode as u32;
    let valid = match mode {
        // It does not look at the flags.
        MPOL_DEFAULT if list.is_none() => return Ok(None),
        // One node, or none for the local one.
        MPOL_PREFERRED => {
            list.is_none_or(|list| nodes != 0 && list.bytes().all(|digit| digit.is_ascii_digit()))
        }
        MPOL_INTERLEAVE | MPOL_WEIGHTED_INTERLEAVE => {
            if list.is_none() {
                nodes = with_memory;
            }
            nodes != 0
        }
        MPOL_LOCAL => list.is_none(),
        // `mpol_new` refuses these without a node.
        MPOL_BIND | MPOL_PREFERRED_MANY => nodes != 0,
        _ => false,
    };
    let flag = match flags {
        None => 0,
        Some("static") => MPOL_F_STATIC_NODES,
        Some("relative") => MPOL_F_RELATIVE_NODES,
        Some(_) => return refused,
    };
    if mode == MPOL_PREFERRED && nodes == 0 {
        mode = MPOL_LOCAL;
    }
    // `mpol_new`: the local policy has no nodes for a flag to be about.
    if !valid || (mode == MPOL_LOCAL && flag != 0) {
        return refused;
    }
    Ok(Some(RangePolicy {
        mode: mode | flag,
        nodemask: nodes,
        home_node: u32::MAX,
    }))
}

/// `mpol_to_str`, as `/proc/mounts` shows the option.
pub(crate) fn show(policy: RangePolicy) -> String {
    let flags = policy.mode & (MPOL_F_STATIC_NODES | MPOL_F_RELATIVE_NODES);
    let mut text = String::from(
        MODES
            .get((policy.mode & !flags) as usize)
            .copied()
            .unwrap_or("unknown"),
    );
    if flags & MPOL_F_STATIC_NODES != 0 {
        text.push_str("=static");
    } else if flags & MPOL_F_RELATIVE_NODES != 0 {
        text.push_str("=relative");
    }
    if policy.nodemask != 0 {
        let nodes = CpuMask::from_u64(policy.nodemask);
        text.push_str(&alloc::format!(":{}", nodes.list()));
    }
    text
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use crate::{FsInstance, TmpFs};
    use core::future::Future;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_tmpfs_mpol_parses_as_linux() -> TestResult {
        // Node 0 has memory on every machine, the last id on none we test on.
        let accepted = [
            ("local", "local"),
            ("prefer", "local"),
            ("prefer:0", "prefer:0"),
            ("bind:0", "bind:0"),
            ("bind=static:0", "bind=static:0"),
            ("bind:0=relative", "bind=relative:0"),
            ("interleave:0,0", "interleave:0"),
            ("weighted interleave:0-0", "weighted interleave:0"),
            ("prefer (many):0", "prefer (many):0"),
        ];
        for (text, shown) in accepted {
            match parse(text) {
                Ok(Some(policy)) if show(policy) == shown => {}
                _ => return TestResult::Fail("a policy Linux takes was refused or shown wrong"),
            }
        }
        if parse("default") != Ok(None) || parse("default=static") != Ok(None) {
            return TestResult::Fail("mpol=default must be no policy");
        }
        let every = parse("interleave").ok().flatten();
        if every.map(|policy| policy.nodemask) != Some(narf_memory::online_node_mask()) {
            return TestResult::Fail("interleave without nodes must take all with memory");
        }
        let refused = [
            "",
            "Bind:0",
            "bind",
            "bind:",
            "bind:15",
            "bind:0-",
            "bind=dynamic:0",
            "prefer:0-0",
            "prefer:",
            "prefer=static",
            "local:0",
            "local=static",
            "default:0",
            "prefer (many)",
        ];
        let last_has_memory = narf_memory::online_node_mask() & (1 << 15) != 0;
        for text in refused {
            if parse(text).is_ok() && !(text == "bind:15" && last_has_memory) {
                return TestResult::Fail("a policy Linux refuses was taken");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!("filesystem/tmpfs", smoke_tmpfs_mpol_parses_as_linux);

    fn smoke_tmpfs_mpol_option_list() -> TestResult {
        let split = |text| split_options(text).collect::<alloc::vec::Vec<&str>>();
        if split("size=1M,,mpol=bind:0,2-3,mode=700") != ["size=1M", "mpol=bind:0,2-3", "mode=700"]
            || split("mpol=bind:0,") != ["mpol=bind:0"]
        {
            return TestResult::Fail("the commas of a node list must not end the option");
        }
        if crate::tmpfs_parse_param("mpol", Some("interleave:0,0")).is_err()
            || crate::tmpfs_parse_param("mpol", Some("bind:0,size=1M")).is_ok()
        {
            return TestResult::Fail("one fsconfig parameter must be one option");
        }
        TestResult::Pass
    }
    kernel_test_in!("filesystem/tmpfs", smoke_tmpfs_mpol_option_list);

    /// `mpol_shared_policy_init`: a new file has the mount's policy for all its
    /// pages, a remount changes it for the files after it only, and one with
    /// `mpol=default` changes nothing (`shmem_reconfigure`).
    fn smoke_tmpfs_mpol_is_every_new_files() -> TestResult {
        let Ok(fs) = TmpFs::from_options_with_total("size=64K,mpol=bind:0", 4096, 0, 0) else {
            return TestResult::Fail("mounting with a policy failed");
        };
        let policy_of = |name: &str| {
            let waker = core::task::Waker::noop();
            let mut context = core::task::Context::from_waker(waker);
            let root = fs.root();
            let mut created = root.create(name);
            let core::task::Poll::Ready(Ok(file)) = created.as_mut().poll(&mut context) else {
                return None;
            };
            let mut text = String::new();
            file.with_shared_policy(&mut |policy| {
                for index in [0, 1 << 30] {
                    text.push_str(&policy.at(index).map(show).unwrap_or_default());
                    text.push(' ');
                }
            });
            Some(text)
        };
        if policy_of("first").as_deref() != Some("bind:0 bind:0 ")
            || !fs.show_options().contains(",mpol=bind:0")
        {
            return TestResult::Fail("a new file must start with the mount's policy");
        }
        if fs.reconfigure("mpol=default").is_err()
            || policy_of("second").as_deref() != Some("bind:0 bind:0 ")
        {
            return TestResult::Fail("remounting with mpol=default must keep the policy");
        }
        if fs.reconfigure("mpol=bind").is_ok() || fs.reconfigure("mpol=prefer:0").is_err() {
            return TestResult::Fail("a remount must check the policy it is given");
        }
        if policy_of("third").as_deref() != Some("prefer:0 prefer:0 ") {
            return TestResult::Fail("a remount must change the policy of the files after it");
        }
        TestResult::Pass
    }
    kernel_test_in!("filesystem/tmpfs", smoke_tmpfs_mpol_is_every_new_files);
}
