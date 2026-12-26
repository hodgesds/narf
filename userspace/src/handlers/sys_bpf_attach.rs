// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `bpf(2)` — the attach commands.
//!
//! `BPF_PROG_ATTACH` / `BPF_PROG_DETACH` (the legacy pair) and
//! `BPF_LINK_CREATE` / `BPF_LINK_UPDATE` / `BPF_LINK_DETACH` (the modern one,
//! and the one libbpf and systemd reach for). Split out of `sys_bpf.rs` because
//! this is where Linux's `enum bpf_attach_type` gets translated into NARF's
//! attach surfaces, and that translation is most of the code.
//!
//! ## What NARF has to attach to
//!
//! Two hooks, both `Atomic`:
//!
//! * **`BPF_TRACE_FENTRY`** → a `narf_tracing::dispatch` probe site. NARF's
//!   dynamic probes are the fentry-shaped hook — `sys_bpf.rs` already maps
//!   `BPF_PROG_TYPE_TRACING` onto them — and they run with IRQs masked.
//! * **`BPF_XDP`** → the interface's XDP slot, ahead of
//!   `narf_net::bypass::classifier`'s bypass table.
//!
//! With cgroups built in, `BPF_CGROUP_DEVICE` is a third surface: programs
//! attach to a cgroup directory fd through `BPF_PROG_ATTACH` with Linux's
//! override/multi rules, kept by `crate::cgroup_bpf` (the cgroup-v2 device
//! controller).
//!
//! Every other `bpf_attach_type` Linux defines is `ENOTSUP`, and a value
//! outside the enum entirely is `EINVAL`. That distinction is the contract: a
//! probing loader has to be able to tell "this kernel does not do that" from
//! "you passed nonsense", and collapsing both into `EINVAL` makes feature
//! detection guesswork.
//!
//! ## Naming the target: two deliberate ABI divergences
//!
//! **Fentry takes a probe id; raw tracepoints take a registered name.** Linux
//! names an fentry target by BTF id (`link_create.target_btf_id`), which NARF
//! still does not have, so `target_fd` carries the `u32` dispatch id there.
//! `BPF_RAW_TRACEPOINT_OPEN`, however, resolves its string through tracing's
//! explicit named-probe registry. Static `probe!` metadata alone is not enough:
//! a site must register and retain the returned dispatch id, ensuring every
//! successfully resolved name reaches a site that can actually call `fire`.
//! // LINUX-GAP: no BTF-based fentry target resolution.
//!
//! **XDP takes an ifindex, resolved the way NARF's rtnetlink assigns them.**
//! `net/src/bypass/classifier.rs` keys its XDP slot by interface *name*, and
//! the only ifindex numbering NARF publishes to userspace is the one
//! `netlink_route`'s `RTM_GETLINK` dump uses: 1 is a synthetic loopback, and
//! registered NICs follow at 2, 3, … in registration order.
//! [`iface_for_ifindex`] reproduces that from the same public source
//! `netlink_route` derives it from (`narf_net::iface::snapshot_all`), and
//! `smoke_bpf_syscall_link_close_detaches_xdp` pins the numbering by
//! registering an interface, computing its index from `snapshot_all`, and
//! checking that frames *on that name* are the ones the program sees.
//! // LINUX-GAP: Linux attaches XDP through rtnetlink `IFLA_XDP`, not through
//! `bpf(2)`. NARF's rtnetlink has no `IFLA_XDP`, so accepting `BPF_XDP` here
//! gives a loader one working path instead of none.

#[allow(unused_imports)]
use super::*;

use alloc::string::String;
use alloc::sync::Arc;

use narf_bpf::link::{self, BpfLink, LinkCaps, LinkError, LinkFile, LinkTarget};
use narf_bpf::prog::{BpfAttach, BpfProg, ProgFile};
use narf_capabilities::{Cap, Grant};
use narf_tracing::dispatch::ProbeHandlerInstall;

/// The sockmap attach types (`narf_bpf::sockmap`), routed there before the
/// hook table below.
#[path = "sys_bpf_sockmap.rs"]
mod sockmap_attach;

/// `union bpf_attr`, zero-extended. Same rule and same bound as `sys_bpf.rs`:
/// Linux accepts any size and zero-extends
/// (`kernel/bpf/syscall.c::bpf_check_uarg_tail_zero`) so that an older binary
/// works on a newer kernel and vice versa.
const ATTR_BUF: usize = 256;

// `enum bpf_prog_type` values relevant to this module. Kept local because the
// program loader and attach handlers are sibling modules.
const BPF_PROG_TYPE_RAW_TRACEPOINT: u32 = 17;
const BPF_PROG_TYPE_TRACING: u32 = 26;
const BPF_PROG_TYPE_XDP: u32 = 6;

// `enum bpf_attach_type`, from include/uapi/linux/bpf.h. Only the two NARF has
// a surface for are named; the rest are handled by range.
const BPF_TRACE_FENTRY: u32 = 24;
/// `BPF_TRACE_ITER` — an iterator link (see `crate::bpf_iter`). Not a hook
/// attachment, so it bypasses `resolve_target` and the claim table entirely.
const BPF_TRACE_ITER: u32 = 28;
const BPF_XDP: u32 = 37;
/// The attach type of a link to a perf event, a tracepoint's too.
const BPF_PERF_EVENT: u32 = 41;
/// `__MAX_BPF_ATTACH_TYPE` as of Linux 6.18. Anything at or above it is not a
/// value Linux defines, so it is `EINVAL` rather than `ENOTSUP`.
const MAX_BPF_ATTACH_TYPE: u32 = 59;

// `struct { … }` (PROG_ATTACH / PROG_DETACH) field offsets.
const PA_TARGET: usize = 0;
const PA_ATTACH_BPF_FD: usize = 4;
const PA_ATTACH_TYPE: usize = 8;
const PA_ATTACH_FLAGS: usize = 12;
#[cfg(feature = "cgroup")]
const PA_REPLACE_BPF_FD: usize = 16;
#[cfg(feature = "cgroup")]
const PA_EXPECTED_REVISION: usize = 24;

// `struct { … } link_create` field offsets.
const LC_PROG_FD: usize = 0;
const LC_TARGET: usize = 4;
const LC_ATTACH_TYPE: usize = 8;
const LC_FLAGS: usize = 12;
/// `link_create.perf_event.bpf_cookie`.
const LC_PERF_COOKIE: usize = 16;
/// `BPF_LINK_CREATE_LAST_FIELD`: up to `link_create.uprobe_multi.path_fd`.
const LC_END: usize = 64;

// `struct { … } link_update` field offsets.
const LU_LINK_FD: usize = 0;
const LU_NEW_PROG_FD: usize = 4;
const LU_FLAGS: usize = 8;
const LU_OLD_PROG_FD: usize = 12;

// `struct { … } link_detach` field offsets.
const LD_LINK_FD: usize = 0;

// `struct { … } raw_tracepoint` field offsets.
const RT_NAME: usize = 0;
const RT_PROG_FD: usize = 8;
const RT_RESERVED: usize = 12;
const RT_COOKIE: usize = 16;
const RT_END: usize = 24;

/// `BPF_F_REPLACE` — `link_update.old_prog_fd` names the program the caller
/// believes is attached, and the update applies only if it is.
const BPF_F_REPLACE: u32 = 1 << 2;

/// The capabilities every attach on this path presents.
///
/// Minted once and cached. `Cap::bootstrap_with` allocates an object-table slot
/// per call, so minting per attach would leak one per `BPF_LINK_CREATE` — and
/// links are created in loops by real loaders.
///
/// As with `sys_bpf.rs`'s `load_cap`, these are **plumbing, not the
/// authorisation check**: a capability the syscall mints for itself proves
/// nothing, and `check_live()` on it only proves nothing has revoked it since.
/// The gate is the per-task credential check in `sys_bpf`, which runs before
/// this module is reached. The liveness checks below still matter — a revoked
/// grant must stop working even though this handler minted it — but they are
/// the *second* line, not the first.
fn link_caps() -> LinkCaps {
    use narf_lib::sync::IrqSafeSpinLock;
    static SLOT: IrqSafeSpinLock<Option<LinkCaps>> = IrqSafeSpinLock::new(None);
    let mut g = SLOT.lock();
    if g.is_none() {
        let attach: &'static _ = alloc::boxed::Box::leak(alloc::boxed::Box::new(
            Cap::<BpfAttach, Grant>::bootstrap_with(&crate::creator::creator())
                .expect("creator-gated mint (#1538)"),
        ));
        let probe_install: &'static _ = alloc::boxed::Box::leak(alloc::boxed::Box::new(
            Cap::<ProbeHandlerInstall, Grant>::bootstrap_with(&crate::creator::creator())
                .expect("creator-gated mint (#1538)"),
        ));
        *g = Some(LinkCaps {
            attach,
            probe_install,
        });
    }
    g.expect("just installed")
}

fn u32_at(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

fn u64_at(buf: &[u8], off: usize) -> u64 {
    let mut b = [0u8; 8];
    b.copy_from_slice(&buf[off..off + 8]);
    u64::from_le_bytes(b)
}

/// Copy `size` bytes of `union bpf_attr` into a zeroed buffer of our own.
///
/// A local copy of `sys_bpf.rs`'s reader rather than a shared one: the rule it
/// implements (accept any size, zero-extend the tail) is Linux's ABI contract
/// for every `bpf(2)` command, so each command block owning its reader costs a
/// few lines and keeps the attach commands from being coupled to the map
/// commands' buffer.
fn read_attr(attr_uptr: u64, size: usize) -> Result<[u8; ATTR_BUF], i64> {
    if attr_uptr == 0 || size == 0 || size > ATTR_BUF {
        return Err(-EINVAL);
    }
    let mut buf = [0u8; ATTR_BUF];
    // SAFETY: caller-supplied pointer, range-validated inside `copy_from_user`,
    // which also opens and closes the SMAP window and converts a fault into
    // `Err(EFAULT)` rather than a kernel panic.
    unsafe { copy_from_user(&mut buf[..size], attr_uptr) }.map_err(|e| -(e as i64))?;
    Ok(buf)
}

/// Recover a loaded program from a file descriptor.
///
/// The same resolution `BPF_PROG_TEST_RUN` uses: fd table → `Arc<dyn FileOps>`
/// → `as_any().downcast_ref::<ProgFile>()`. `EBADF` for an fd that names
/// nothing, `EINVAL` for one that names something that is not a program —
/// which is the confusion the downcast exists to catch.
fn prog_from_fd(fd: u32) -> Result<Arc<BpfProg>, i64> {
    let ops = match fd::with_table(current_task_id(), |t| t.get(fd).map(|e| e.ops.clone())) {
        Some(Some(o)) => o,
        _ => return Err(-EBADF),
    };
    ops.as_any()
        .and_then(|a| a.downcast_ref::<ProgFile>())
        .map(ProgFile::prog)
        .ok_or(-EINVAL)
}

/// `bpf_prog_get_type_dev(fd, BPF_PROG_TYPE_XDP, ..)` for netlink
/// `IFLA_XDP_FD` / `IFLA_XDP_EXPECTED_FD` (`dev_change_xdp_fd`), installed as
/// net's `XdpProgFdResolver`: `-EBADF` for an fd that names nothing,
/// `-EINVAL` for one that is not an XDP program.
pub(crate) fn xdp_prog_fd_resolver(
    fd: i32,
) -> Result<Arc<dyn narf_net::bypass::classifier::XdpProgram>, i32> {
    let fd = u32::try_from(fd).map_err(|_| -(EBADF as i32))?;
    let prog = prog_from_fd(fd).map_err(|e| e as i32)?;
    if prog.linux_prog_type() != Some(BPF_PROG_TYPE_XDP) {
        return Err(-(EINVAL as i32));
    }
    narf_bpf::attach_xdp::as_xdp_program(prog).map_err(|_| -(EINVAL as i32))
}

/// Recover a link from a file descriptor.
fn link_from_fd(fd: u32) -> Result<Arc<BpfLink>, i64> {
    let ops = match fd::with_table(current_task_id(), |t| t.get(fd).map(|e| e.ops.clone())) {
        Some(Some(o)) => o,
        _ => return Err(-EBADF),
    };
    ops.as_any()
        .and_then(|a| a.downcast_ref::<LinkFile>())
        .map(LinkFile::link)
        .ok_or(-EINVAL)
}

/// The interface that has `ifindex` — the number rtnetlink, SIOCGIFINDEX and
/// sysfs report for it, fixed when the device registered (`dev_new_index`).
/// `smoke_bpf_syscall_link_close_detaches_xdp` pins it end to end: it attaches
/// to the ifindex `iface::ifindex_of` reports for an interface and checks that
/// traffic *on that interface's name* is what the attached program sees.
///
/// `None` for an ifindex that names no *classifier-reachable* interface —
/// including ifindex 1. The loopback is synthetic: `bypass::classifier::classify`
/// is only reached from the L2 RX path of a registered NIC
/// (`tcp_stack.rs`), so a program attached to `lo` would never run. Refusing
/// is the point — an XDP filter that installs cleanly and never fires is the
/// failure mode this whole surface is built to avoid.
fn iface_for_ifindex(ifindex: u32) -> Option<String> {
    if ifindex < 2 {
        return None;
    }
    narf_net::iface::snapshot_all()
        .into_iter()
        .find(|nic| nic.ifindex == ifindex)
        .map(|nic| nic.name)
}

/// The inverse of [`iface_for_ifindex`], for `bpf_link_info.xdp.ifindex`.
///
/// Kept beside its inverse deliberately: both read the one per-device ifindex
/// `narf_net::iface` assigns. `None` for a name no longer registered — an
/// interface can be removed while a link on it is still held, and reporting a
/// stale index would be worse than reporting none.
pub(crate) fn ifindex_for_iface(name: &str) -> Option<u32> {
    narf_net::iface::ifindex_of(name)
}

/// Translate `(attach_type, target)` into the hook it names.
///
/// `Err` carries the errno directly, because the two failure modes are
/// deliberately different errnos and folding them would lose the distinction
/// this module's header argues for.
fn resolve_target(attach_type: u32, target: u32) -> Result<LinkTarget, i64> {
    match attach_type {
        BPF_TRACE_FENTRY => {
            // `dispatch::reserve_probe_id` starts at 1 and reserves 0 as
            // "unassigned", so 0 never names a site.
            if target == 0 {
                return Err(-EINVAL);
            }
            Ok(LinkTarget::Probe(target))
        }
        BPF_XDP => iface_for_ifindex(target)
            .map(LinkTarget::Xdp)
            .ok_or(-ENODEV),
        // `attach_type_to_prog_type` knows no type for it: only a link
        // (`perf_link_create`) and `PERF_EVENT_IOC_SET_BPF` attach to an event.
        BPF_PERF_EVENT => Err(-EINVAL),
        // LINUX-GAP: cgroup hooks, sockmap/sk_msg, LSM, flow dissector,
        // struct_ops-as-a-link, netfilter, tcx, kprobe/uprobe
        // multi, and the rest. NARF has no surface for any of them —
        // `struct_ops` installs through its generated typed builder/link API, which is
        // a kernel-side trait slot rather than an fd-shaped link. `ENOTSUP`
        // says "this kernel does not do that"; the `EINVAL` below says "that is
        // not a thing".
        t if t < MAX_BPF_ATTACH_TYPE => Err(-ENOTSUP),
        _ => Err(-EINVAL),
    }
}

/// Whether a syscall-loaded program may use one of NARF's generic attach
/// surfaces. Raw-tracepoint programs have their own name-based command and
/// must not become fentry, XDP, or iterator programs merely because all of
/// those paths currently execute in an atomic context.
fn generic_attach_type_matches(prog: &BpfProg) -> bool {
    prog.linux_prog_type()
        .is_none_or(|prog_type| prog_type == BPF_PROG_TYPE_TRACING)
}

fn hook_type_matches(target: &LinkTarget, prog: &BpfProg) -> bool {
    match target {
        LinkTarget::Probe(_) => generic_attach_type_matches(prog),
        LinkTarget::Xdp(_) => prog.linux_prog_type() == Some(BPF_PROG_TYPE_XDP),
    }
}

fn link_update_type_matches(link: &BpfLink, prog: &BpfProg) -> bool {
    if link.raw_tracepoint().is_some() {
        prog.linux_prog_type() == Some(BPF_PROG_TYPE_RAW_TRACEPOINT)
    } else {
        hook_type_matches(link.target(), prog)
    }
}

/// Map a link-layer failure onto the errno Linux uses for it.
fn errno(e: LinkError) -> i64 {
    match e {
        LinkError::AuthorityRevoked => -EPERM,
        // Spec §4.5: attaching a program verified for the other execution
        // context is a *type* error, and Linux answers a program-type/attach-type
        // mismatch with `EINVAL`.
        LinkError::ContextMismatch => -EINVAL,
        LinkError::Busy => -EBUSY,
        LinkError::TableFull => -ENOSPC,
        LinkError::NotAttached => -ENOENT,
        // Only an XDP link reaches it: `bpf_xdp_link_update` answers an
        // `old_prog` the link does not hold with -EPERM.
        LinkError::ProgMismatch => -EPERM,
        LinkError::NoAtomicReplace => -ENOTSUP,
        LinkError::Refused => -EINVAL,
        LinkError::Driver(errno) => -i64::from(errno),
    }
}

// ── BPF_PROG_ATTACH / BPF_PROG_DETACH ───────────────────────────────

pub(crate) fn bpf_prog_attach(attr_uptr: u64, size: usize) -> i64 {
    let attr = match read_attr(attr_uptr, size) {
        Ok(a) => a,
        Err(e) => return e,
    };
    if size < PA_ATTACH_FLAGS + 4 {
        return -EINVAL;
    }
    if let Some(which) = narf_bpf::sockmap::Which::from_attach_type(u32_at(&attr, PA_ATTACH_TYPE)) {
        return sockmap_attach::prog_attach(&attr, which);
    }
    #[cfg(feature = "cgroup")]
    if u32_at(&attr, PA_ATTACH_TYPE) == crate::cgroup_bpf::BPF_CGROUP_DEVICE {
        return cgroup_device_attach(&attr);
    }
    // LINUX-GAP: `BPF_F_ALLOW_OVERRIDE` / `BPF_F_ALLOW_MULTI` / `BPF_F_REPLACE`
    // all describe how *several* programs share one attach point, which is a
    // cgroup-hierarchy concept. Both NARF hooks hold exactly one program, so
    // accepting these flags would be a lie about the resulting behaviour —
    // `EINVAL`, which is what Linux returns when a hook does not support them.
    if u32_at(&attr, PA_ATTACH_FLAGS) != 0 {
        return -EINVAL;
    }
    let target = match resolve_target(u32_at(&attr, PA_ATTACH_TYPE), u32_at(&attr, PA_TARGET)) {
        Ok(t) => t,
        Err(e) => return e,
    };
    let prog = match prog_from_fd(u32_at(&attr, PA_ATTACH_BPF_FD)) {
        Ok(p) => p,
        Err(e) => return e,
    };
    if !hook_type_matches(&target, &prog) {
        return -EINVAL;
    }
    match link::prog_attach(link_caps(), &target, prog) {
        Ok(()) => 0,
        Err(e) => errno(e),
    }
}

pub(crate) fn bpf_prog_detach(attr_uptr: u64, size: usize) -> i64 {
    let attr = match read_attr(attr_uptr, size) {
        Ok(a) => a,
        Err(e) => return e,
    };
    if size < PA_ATTACH_TYPE + 4 {
        return -EINVAL;
    }
    if let Some(which) = narf_bpf::sockmap::Which::from_attach_type(u32_at(&attr, PA_ATTACH_TYPE)) {
        return sockmap_attach::prog_detach(&attr, which);
    }
    #[cfg(feature = "cgroup")]
    if u32_at(&attr, PA_ATTACH_TYPE) == crate::cgroup_bpf::BPF_CGROUP_DEVICE {
        return cgroup_device_detach(&attr);
    }
    let target = match resolve_target(u32_at(&attr, PA_ATTACH_TYPE), u32_at(&attr, PA_TARGET)) {
        Ok(t) => t,
        Err(e) => return e,
    };
    // The target alone names what goes away, without a descriptor that shows
    // it is the caller's. Linux takes an XDP program off an interface through
    // rtnetlink, which asks for CAP_NET_ADMIN; a probe needs what loading a
    // program for it does.
    let cap = match target {
        LinkTarget::Xdp(_) => CAP_NET_ADMIN,
        LinkTarget::Probe(_) => CAP_PERFMON,
    };
    if !bpf_token_capable(cap) {
        return -EPERM;
    }
    // LINUX-GAP: `attach_bpf_fd` is not read. Linux only consults it to pick
    // *which* of several `BPF_F_ALLOW_MULTI` programs to remove, and NARF's
    // hooks hold one. Validating it would imply a per-program detach that does
    // not exist.
    match link::prog_detach(link_caps(), &target) {
        Ok(()) => 0,
        Err(e) => errno(e),
    }
}

// ── BPF_CGROUP_DEVICE (cgroup v2 device controller) ─────────────────

/// `cgroup_get_from_fd`: the cgroup v2 directory `fd` names, `EBADF` for an
/// fd that is not one and `ENOENT` when its cgroup is gone
/// (`css_tryget_online_from_dir`).
#[cfg(feature = "cgroup")]
pub(crate) fn cgroup_from_fd(fd: u32) -> Result<Arc<narf_filesystem::cgroupfs::Cgroup>, i64> {
    let cgroup = cgroup_of_fd(current_task_id(), fd).ok_or(-EBADF)?;
    if cgroup.is_online() {
        Ok(cgroup)
    } else {
        Err(-ENOENT)
    }
}

/// `bpf_prog_get_type(fd, BPF_PROG_TYPE_CGROUP_DEVICE)`.
#[cfg(feature = "cgroup")]
fn device_prog_from_fd(fd: u32) -> Result<Arc<BpfProg>, i64> {
    let prog = prog_from_fd(fd)?;
    if prog.linux_prog_type() != Some(narf_bpf::prog::BPF_PROG_TYPE_CGROUP_DEVICE) {
        return Err(-EINVAL);
    }
    Ok(prog)
}

/// `cgroup_bpf_prog_attach` for `BPF_CGROUP_DEVICE`.
#[cfg(feature = "cgroup")]
fn cgroup_device_attach(attr: &[u8; ATTR_BUF]) -> i64 {
    use crate::cgroup_bpf::{BPF_F_ALLOW_MULTI, BPF_F_ALLOW_OVERRIDE, BPF_F_REPLACE};
    let flags = u32_at(attr, PA_ATTACH_FLAGS);
    // LINUX-GAP: `BPF_F_BEFORE` / `BPF_F_AFTER` / `BPF_F_ID` /
    // `BPF_F_PREORDER` ordering is not implemented, so those bits are
    // refused rather than ignored.
    if flags & !(BPF_F_ALLOW_OVERRIDE | BPF_F_ALLOW_MULTI | BPF_F_REPLACE) != 0 {
        return -EINVAL;
    }
    let prog = match device_prog_from_fd(u32_at(attr, PA_ATTACH_BPF_FD)) {
        Ok(p) => p,
        Err(e) => return e,
    };
    let cg = match cgroup_from_fd(u32_at(attr, PA_TARGET)) {
        Ok(c) => c,
        Err(e) => return e,
    };
    let replace = if flags & BPF_F_ALLOW_MULTI != 0 && flags & BPF_F_REPLACE != 0 {
        match device_prog_from_fd(u32_at(attr, PA_REPLACE_BPF_FD)) {
            Ok(p) => Some(p),
            Err(e) => return e,
        }
    } else {
        None
    };
    match crate::cgroup_bpf::attach(
        &cg,
        prog,
        flags,
        replace,
        u64_at(attr, PA_EXPECTED_REVISION),
    ) {
        Ok(()) => 0,
        Err(e) => e,
    }
}

/// `cgroup_bpf_prog_detach` for `BPF_CGROUP_DEVICE`.
#[cfg(feature = "cgroup")]
fn cgroup_device_detach(attr: &[u8; ATTR_BUF]) -> i64 {
    let cg = match cgroup_from_fd(u32_at(attr, PA_TARGET)) {
        Ok(c) => c,
        Err(e) => return e,
    };
    // An fd that is not a device program is "no program", as Linux's
    // `IS_ERR(prog) → prog = NULL`.
    let prog = device_prog_from_fd(u32_at(attr, PA_ATTACH_BPF_FD)).ok();
    let net_capable = bpf_token_capable(CAP_NET_ADMIN);
    match crate::cgroup_bpf::detach(
        &cg,
        prog.as_ref(),
        u64_at(attr, PA_EXPECTED_REVISION),
        net_capable,
    ) {
        Ok(()) => 0,
        Err(e) => e,
    }
}

/// `__cgroup_bpf_query` for `BPF_CGROUP_DEVICE`.
#[cfg(feature = "cgroup")]
fn cgroup_device_query(attr_uptr: u64, size: usize, attr: &[u8; ATTR_BUF]) -> i64 {
    let query_flags = u32_at(attr, Q_QUERY_FLAGS);
    if query_flags & !crate::cgroup_bpf::BPF_F_QUERY_EFFECTIVE != 0 {
        return -EINVAL;
    }
    let effective = query_flags & crate::cgroup_bpf::BPF_F_QUERY_EFFECTIVE != 0;
    let prog_attach_flags = if size >= Q_PROG_ATTACH_FLAGS + 8 {
        u64_at(attr, Q_PROG_ATTACH_FLAGS)
    } else {
        0
    };
    if effective && prog_attach_flags != 0 {
        return -EINVAL;
    }
    let cg = match cgroup_from_fd(u32_at(attr, Q_TARGET)) {
        Ok(c) => c,
        Err(e) => return e,
    };
    let result = crate::cgroup_bpf::query(&cg, effective);
    let total = result.ids.len() as u32;
    let put = |off: usize, bytes: &[u8]| -> Result<(), i64> {
        // SAFETY: one field of the caller's `attr`, range-checked inside
        // `copy_to_user`, which brackets SMAP and turns a fault into EFAULT.
        unsafe { copy_to_user(attr_uptr + off as u64, bytes) }.map_err(|e| -(e as i64))
    };
    if let Err(e) = put(Q_ATTACH_FLAGS, &result.attach_flags.to_le_bytes()) {
        return e;
    }
    if let Err(e) = put(Q_COUNT, &total.to_le_bytes()) {
        return e;
    }
    if size >= Q_REVISION + 8 {
        if let Err(e) = put(Q_REVISION, &result.revision.to_le_bytes()) {
            return e;
        }
    }
    let capacity = u32_at(attr, Q_COUNT);
    let prog_ids = u64_at(attr, Q_PROG_IDS);
    if capacity == 0 || prog_ids == 0 || total == 0 {
        return 0;
    }
    let (n, ret) = if capacity < total {
        (capacity as usize, -ENOSPC)
    } else {
        (total as usize, 0)
    };
    for (i, id) in result.ids.iter().take(n).enumerate() {
        // SAFETY: element `i < n <= capacity` of the caller's `prog_ids`
        // array, range-checked inside `copy_to_user`.
        if let Err(e) = unsafe { copy_to_user(prog_ids + 4 * i as u64, &id.to_le_bytes()) } {
            return -(e as i64);
        }
        if prog_attach_flags != 0 {
            // SAFETY: as above, for the parallel `prog_attach_flags` array.
            let r = unsafe {
                copy_to_user(
                    prog_attach_flags + 4 * i as u64,
                    &result.attach_flags.to_le_bytes(),
                )
            };
            if let Err(e) = r {
                return -(e as i64);
            }
        }
    }
    ret
}

// ── BPF_LINK_CREATE / UPDATE / DETACH ───────────────────────────────

pub(crate) fn bpf_link_create(attr_uptr: u64, size: usize) -> i64 {
    let attr = match read_attr(attr_uptr, size) {
        Ok(a) => a,
        Err(e) => return e,
    };
    if size < LC_FLAGS + 4 {
        return -EINVAL;
    }
    if let Some(which) = narf_bpf::sockmap::Which::from_attach_type(u32_at(&attr, LC_ATTACH_TYPE)) {
        return sockmap_attach::link_create(&attr, which);
    }
    if u32_at(&attr, LC_ATTACH_TYPE) == BPF_PERF_EVENT || is_perf_prog(u32_at(&attr, LC_PROG_FD)) {
        return perf_link_create(&attr, size);
    }
    // `link_create.flags`: for an XDP link they are the link's `XDP_FLAGS_*`
    // (`bpf_xdp_link_attach`: `link->flags`), which `dev_xdp_attach`
    // validates (mode bits only, one of them). Every other flag Linux defines
    // selects behaviour of an attach type NARF does not have (kprobe-multi
    // return probes, tcx ordering), so silently ignoring one would change what
    // the caller thinks it installed.
    let flags = u32_at(&attr, LC_FLAGS);
    if flags != 0 && u32_at(&attr, LC_ATTACH_TYPE) != BPF_XDP {
        return -EINVAL;
    }
    // An iterator link is not a hook attachment — it binds a program to a target
    // *kind* for `BPF_ITER_CREATE` to read — so it takes its own path, before
    // `resolve_target` (which only knows the hooks) is consulted.
    if u32_at(&attr, LC_ATTACH_TYPE) == BPF_TRACE_ITER {
        return create_iter_link(&attr);
    }
    let target = match resolve_target(u32_at(&attr, LC_ATTACH_TYPE), u32_at(&attr, LC_TARGET)) {
        Ok(t) => t,
        Err(e) => return e,
    };
    let prog = match prog_from_fd(u32_at(&attr, LC_PROG_FD)) {
        Ok(p) => p,
        Err(e) => return e,
    };
    if !hook_type_matches(&target, &prog) {
        return -EINVAL;
    }
    let created = match target {
        LinkTarget::Xdp(iface) => BpfLink::create_xdp(link_caps(), iface, prog, flags),
        t => BpfLink::create(link_caps(), t, prog),
    };
    let bpf_link = match created {
        Ok(l) => l,
        Err(e) => return errno(e),
    };

    let ops: Arc<dyn narf_filesystem::FileOps> = Arc::new(LinkFile::new(bpf_link));
    match fd::install(
        current_task_id(),
        crate::fd::FdEntry {
            ops,
            offset: 0,
            // As for program and map fds: Linux's `bpf_link_new_fd` passes
            // `O_CLOEXEC`, because a leaked link fd is a leaked capability —
            // and here it is also a leaked *attach*, since the link detaches
            // only when its last fd closes.
            flags: crate::fd::FD_CLOEXEC,
            status_flags: 0,
        },
    ) {
        Some(n) => n as i64,
        // `with_table` yields `None` when the calling task has no fd table at
        // all, so the closure never ran and `ops` is dropped here — which runs
        // `LinkFile`'s drop and therefore the link's, undoing the attach rather
        // than orphaning it with no handle left to undo it. `EMFILE` is the
        // errno `sys_bpf.rs` already uses for the same shape.
        None => -EMFILE,
    }
}

/// Whether `prog` is of a type that a link attaches to a perf event.
/// LINUX-GAP: NARF has no `BPF_PROG_TYPE_KPROBE`.
fn is_perf_prog_type(prog: &BpfProg) -> bool {
    matches!(
        prog.linux_prog_type(),
        Some(
            narf_bpf::prog::BPF_PROG_TYPE_PERF_EVENT | narf_bpf::prog::BPF_PROG_TYPE_TRACEPOINT
        )
    )
}

fn is_perf_prog(fd: u32) -> bool {
    prog_from_fd(fd).is_ok_and(|prog| is_perf_prog_type(&prog))
}

/// `link_create` for a program of a perf event or for one that asks to be, and
/// `bpf_perf_link_attach`.
fn perf_link_create(attr: &[u8; ATTR_BUF], size: usize) -> i64 {
    // CHECK_ATTR(BPF_LINK_CREATE).
    if size > LC_END && attr[LC_END..size].iter().any(|b| *b != 0) {
        return -EINVAL;
    }
    let prog = match prog_from_fd(u32_at(attr, LC_PROG_FD)) {
        Ok(p) => p,
        Err(e) => return e,
    };
    // bpf_prog_attach_check_attach_type.
    if !is_perf_prog_type(&prog) || u32_at(attr, LC_ATTACH_TYPE) != BPF_PERF_EVENT {
        return -EINVAL;
    }
    if u32_at(attr, LC_FLAGS) != 0 {
        return -EINVAL;
    }
    // perf_event_get: -EBADF for a file that is no perf event, too.
    let target = u32_at(attr, LC_TARGET);
    let event = match fd::with_table(current_task_id(), |t| t.get(target).map(|e| e.ops.clone())) {
        Some(Some(ops)) => ops,
        _ => return -EBADF,
    };
    match crate::perf_event::bpf_link::create(prog, event, u64_at(attr, LC_PERF_COOKIE)) {
        // Without room for a descriptor the link goes again, and with it the
        // attachment.
        Ok(link) => open_cloexec_fd(link),
        Err(e) => -e,
    }
}

/// Whether `fd` is of a link to a perf event.
fn is_perf_link(fd: u32) -> bool {
    let ops = match fd::with_table(current_task_id(), |t| t.get(fd).map(|e| e.ops.clone())) {
        Some(Some(o)) => o,
        _ => return false,
    };
    ops.as_any()
        .is_some_and(|a| a.is::<crate::perf_event::bpf_link::PerfEventLinkFile>())
}

/// Open a fresh close-on-exec fd over `ops`, returning the fd number or the
/// errno. Shared by the link and iterator create paths; `O_CLOEXEC` because a
/// leaked bpf object fd is a leaked capability (Linux does the same).
fn open_cloexec_fd(ops: Arc<dyn narf_filesystem::FileOps>) -> i64 {
    match fd::install(
        current_task_id(),
        crate::fd::FdEntry {
            ops,
            offset: 0,
            flags: crate::fd::FD_CLOEXEC,
            status_flags: 0,
        },
    ) {
        Some(n) => n as i64,
        None => -EMFILE,
    }
}

/// Copy Linux's bounded raw-tracepoint name.
///
/// Linux reads at most 127 bytes and forcibly terminates its local 128-byte
/// buffer. An unterminated prefix is therefore a valid lookup key, though it
/// will normally miss the registry.
fn raw_tracepoint_name(uptr: u64) -> Result<String, i64> {
    if uptr == 0 {
        return Err(-EFAULT);
    }
    let mut bytes = alloc::vec::Vec::with_capacity(127);
    for i in 0..127u64 {
        let mut byte = 0u8;
        let src = uptr.checked_add(i).ok_or(-EFAULT)?;
        // SAFETY: one caller-provided byte; `copy_from_user` validates the
        // address and SMAP-brackets the access.
        unsafe { copy_from_user(core::slice::from_mut(&mut byte), src) }.map_err(|_| -EFAULT)?;
        if byte == 0 {
            return String::from_utf8(bytes).map_err(|_| -ENOENT);
        }
        bytes.push(byte);
    }
    String::from_utf8(bytes).map_err(|_| -ENOENT)
}

/// `BPF_RAW_TRACEPOINT_OPEN` — resolve a registered name and return an owning
/// close-on-exec link fd whose final close detaches the program.
pub(crate) fn bpf_raw_tracepoint_open(attr_uptr: u64, size: usize) -> i64 {
    let attr = match read_attr(attr_uptr, size) {
        Ok(a) => a,
        Err(e) => return e,
    };
    if size < RT_PROG_FD + 4 || u32_at(&attr, RT_RESERVED) != 0 {
        return -EINVAL;
    }
    if size > RT_END && attr[RT_END..size].iter().any(|byte| *byte != 0) {
        return -EINVAL;
    }
    let prog = match prog_from_fd(u32_at(&attr, RT_PROG_FD)) {
        Ok(prog) => prog,
        Err(e) => return e,
    };
    if prog.linux_prog_type() != Some(BPF_PROG_TYPE_RAW_TRACEPOINT) {
        return -EINVAL;
    }
    let name = match raw_tracepoint_name(u64_at(&attr, RT_NAME)) {
        Ok(name) => name,
        Err(e) => return e,
    };
    let probe_id = match narf_tracing::dispatch::named_probe_id(&name) {
        Some(id) => id,
        None => return -ENOENT,
    };
    let link = match BpfLink::create_raw_tracepoint(
        link_caps(),
        probe_id,
        name,
        u64_at(&attr, RT_COOKIE),
        prog,
    ) {
        Ok(link) => link,
        Err(e) => return errno(e),
    };
    open_cloexec_fd(Arc::new(LinkFile::new(link)))
}

// `struct { … } iter_create` field offsets.
const IC_LINK_FD: usize = 0;
const IC_FLAGS: usize = 4;

/// `BPF_ITER_CREATE` — turn an iterator link fd into a readable iterator fd.
pub(crate) fn bpf_iter_create(attr_uptr: u64, size: usize) -> i64 {
    let attr = match read_attr(attr_uptr, size) {
        Ok(a) => a,
        Err(e) => return e,
    };
    if size < IC_FLAGS + 4 {
        return -EINVAL;
    }
    if u32_at(&attr, IC_FLAGS) != 0 {
        return -EINVAL;
    }
    let link_fd = u32_at(&attr, IC_LINK_FD);
    let ops = match fd::with_table(current_task_id(), |t| t.get(link_fd).map(|e| e.ops.clone())) {
        Some(Some(o)) => o,
        _ => return -EBADF,
    };
    // Iterators live in `crate::bpf_iter`, a linux-compat module; without it
    // the command has no backing.
    match crate::bpf_iter::iter_from_link(&ops) {
        Some(iter) => open_cloexec_fd(iter),
        // The fd is real but is not an iterator link.
        None => -EINVAL,
    }
}

/// `BPF_LINK_CREATE(BPF_TRACE_ITER)` — bind a program to a target kind and hand
/// back an iterator-link fd. The kind rides in `target_fd`, NARF's stand-in for
/// Linux's BTF `iter_info`.
fn create_iter_link(attr: &[u8; ATTR_BUF]) -> i64 {
    // Iterator links live in `crate::bpf_iter`, a linux-compat module.
    {
        let kind = u32_at(attr, LC_TARGET);
        if kind >= crate::bpf_iter::ITER_KIND_COUNT {
            return -EINVAL;
        }
        let prog = match prog_from_fd(u32_at(attr, LC_PROG_FD)) {
            Ok(p) => p,
            Err(e) => return e,
        };
        if !generic_attach_type_matches(&prog) {
            return -EINVAL;
        }
        open_cloexec_fd(Arc::new(crate::bpf_iter::IterLinkFile::new(prog, kind)))
    }
}

pub(crate) fn bpf_link_update(attr_uptr: u64, size: usize) -> i64 {
    let attr = match read_attr(attr_uptr, size) {
        Ok(a) => a,
        Err(e) => return e,
    };
    if size < LU_OLD_PROG_FD + 4 {
        return -EINVAL;
    }
    let flags = u32_at(&attr, LU_FLAGS);
    if flags & !BPF_F_REPLACE != 0 {
        return -EINVAL;
    }
    if let Some(l) = sockmap_attach::sockmap_link_from_fd(u32_at(&attr, LU_LINK_FD)) {
        return sockmap_attach::link_update(&l, &attr, flags);
    }
    if is_perf_link(u32_at(&attr, LU_LINK_FD)) {
        // `bpf_perf_link_lops` has no `update_prog`, which matters only once
        // both programs are found.
        if let Err(e) = prog_from_fd(u32_at(&attr, LU_NEW_PROG_FD)) {
            return e;
        }
        if flags & BPF_F_REPLACE != 0 {
            if let Err(e) = prog_from_fd(u32_at(&attr, LU_OLD_PROG_FD)) {
                return e;
            }
        }
        return -EINVAL;
    }
    let bpf_link = match link_from_fd(u32_at(&attr, LU_LINK_FD)) {
        Ok(l) => l,
        Err(e) => return e,
    };
    let new_prog = match prog_from_fd(u32_at(&attr, LU_NEW_PROG_FD)) {
        Ok(p) => p,
        Err(e) => return e,
    };
    if !link_update_type_matches(&bpf_link, &new_prog) {
        return -EINVAL;
    }
    let old_prog = if flags & BPF_F_REPLACE != 0 {
        match prog_from_fd(u32_at(&attr, LU_OLD_PROG_FD)) {
            Ok(p) => Some(p),
            Err(e) => return e,
        }
    } else {
        None
    };
    match bpf_link.update(new_prog, old_prog.as_ref()) {
        Ok(()) => 0,
        Err(e) => errno(e),
    }
}

pub(crate) fn bpf_link_detach(attr_uptr: u64, size: usize) -> i64 {
    let attr = match read_attr(attr_uptr, size) {
        Ok(a) => a,
        Err(e) => return e,
    };
    if size < LD_LINK_FD + 4 {
        return -EINVAL;
    }
    if let Some(l) = sockmap_attach::sockmap_link_from_fd(u32_at(&attr, LD_LINK_FD)) {
        return sockmap_attach::link_detach(&l);
    }
    // `bpf_perf_link_lops` has no `detach`.
    if is_perf_link(u32_at(&attr, LD_LINK_FD)) {
        return -EOPNOTSUPP;
    }
    let bpf_link = match link_from_fd(u32_at(&attr, LD_LINK_FD)) {
        Ok(l) => l,
        Err(e) => return e,
    };
    // Detaching does not close the fd — the link object stays, answering
    // `BPF_LINK_UPDATE` with `ENOENT` and a second detach with the same. That
    // is Linux's shape too: `bpf_link_detach` leaves the fd valid and the link
    // "dead".
    match bpf_link.detach() {
        Ok(()) => 0,
        Err(e) => errno(e),
    }
}

// `struct { … } query` (BPF_PROG_QUERY) field offsets.
const Q_TARGET: usize = 0;
const Q_ATTACH_TYPE: usize = 4;
const Q_QUERY_FLAGS: usize = 8;
const Q_ATTACH_FLAGS: usize = 12;
const Q_PROG_IDS: usize = 16;
const Q_COUNT: usize = 24;
#[cfg(feature = "cgroup")]
const Q_PROG_ATTACH_FLAGS: usize = 32;
#[cfg(feature = "cgroup")]
const Q_REVISION: usize = 56;

/// `BPF_PROG_QUERY` — report the program(s) attached to a target.
///
/// NARF's hooks are single-slot, so the answer is at most one program id. The
/// `count` field is the in/out capacity/actual convention every enumerating
/// `bpf(2)` command uses: a caller does one call with `count = 0` (or a null
/// `prog_ids`) to learn how many are attached, then sizes its array and calls
/// again. `attach_flags` is always zero — NARF has none of Linux's cgroup
/// multi-attach / override / replace flags, because it has none of those hooks.
pub(crate) fn bpf_prog_query(attr_uptr: u64, size: usize) -> i64 {
    let attr = match read_attr(attr_uptr, size) {
        Ok(a) => a,
        Err(e) => return e,
    };
    // `bpf_net_capable()`.
    if !bpf_token_capable(CAP_NET_ADMIN) {
        return -EPERM;
    }
    if size < Q_COUNT + 4 {
        return -EINVAL;
    }
    #[cfg(feature = "cgroup")]
    if u32_at(&attr, Q_ATTACH_TYPE) == crate::cgroup_bpf::BPF_CGROUP_DEVICE {
        return cgroup_device_query(attr_uptr, size, &attr);
    }
    if let Some(which) = narf_bpf::sockmap::Which::from_attach_type(u32_at(&attr, Q_ATTACH_TYPE)) {
        return sockmap_attach::prog_query(attr_uptr, &attr, which);
    }
    // `query_flags` selects effective vs. attached programs on a cgroup; NARF
    // has neither notion, so any bit is nonsense here rather than ignorable.
    if u32_at(&attr, Q_QUERY_FLAGS) != 0 {
        return -EINVAL;
    }
    let target = match resolve_target(u32_at(&attr, Q_ATTACH_TYPE), u32_at(&attr, Q_TARGET)) {
        Ok(t) => t,
        Err(e) => return e,
    };

    let attached = narf_bpf::link::attached_prog_id(&target);
    let actual = u32::from(attached.is_some());
    let capacity = u32_at(&attr, Q_COUNT);
    let prog_ids_uptr = u64_at(&attr, Q_PROG_IDS);

    // `attach_flags` (out) and `count` (out) go back into the caller's `attr`.
    // SAFETY: each write is one field, range-checked inside `copy_to_user`,
    // which brackets SMAP and turns a fault into `Err(EFAULT)`.
    if let Err(e) = unsafe { copy_to_user(attr_uptr + Q_ATTACH_FLAGS as u64, &0u32.to_le_bytes()) }
    {
        return -(e as i64);
    }
    // SAFETY: as above — one field, range-checked inside `copy_to_user`.
    if let Err(e) = unsafe { copy_to_user(attr_uptr + Q_COUNT as u64, &actual.to_le_bytes()) } {
        return -(e as i64);
    }

    if let Some(id) = attached {
        if prog_ids_uptr != 0 {
            // A buffer too small for the true count is `-ENOSPC`, and `count`
            // above already told the caller how big to make it.
            if capacity < actual {
                return -ENOSPC;
            }
            // SAFETY: `capacity >= 1`, so the one id fits the array the caller
            // described; the write is range-checked inside `copy_to_user`.
            if let Err(e) = unsafe { copy_to_user(prog_ids_uptr, &id.to_le_bytes()) } {
                return -(e as i64);
            }
        }
    }
    0
}
