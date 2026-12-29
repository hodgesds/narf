// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Linux references (v7.1-rc5): security/landlock/syscalls.c, tsync.c
// (`landlock_restrict_sibling_threads`), fs.c (`landlock_append_fs_rule`),
// include/uapi/linux/landlock.h.

//! `landlock_create_ruleset(2)`, `landlock_add_rule(2)` and
//! `landlock_restrict_self(2)`.

use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_filesystem::{FileOps, FileType, HeldInode, InodeHold};
use narf_lib::sync::IrqSafeSpinLock;

use super::{
    access_fs, access_net, path, scope, Domain, Found, Handled, InodeRule, Node, Rules, Ruleset,
    USED,
};
use crate::cred::Cred;
use crate::errno::{to_ret as err, *};
use crate::handlers::{copy_from_user_vec, current_task_id, task_capable_in_own_ns, CAP_SYS_ADMIN};
use crate::syscall::{SyscallReturn, TrapContext};
use narf_lib::tcb_arena::TcbArc;

/// `landlock_abi_version` of Linux 7.1.
const ABI_VERSION: u64 = 9;
/// `landlock_errata`: the fixes that a program may ask for. TCP rights apply to
/// TCP sockets only (1), threads of one process may always signal each other
/// (2), and a directory that was moved out of a bind mount has the rights of
/// both places (3).
const ERRATA: u64 = 0b111;

const CREATE_RULESET_VERSION: u32 = 1 << 0;
const CREATE_RULESET_ERRATA: u32 = 1 << 1;

const RULE_PATH_BENEATH: u32 = 1;
const RULE_NET_PORT: u32 = 2;

const RESTRICT_SELF_LOG_SAME_EXEC_OFF: u32 = 1 << 0;
const RESTRICT_SELF_LOG_NEW_EXEC_ON: u32 = 1 << 1;
const RESTRICT_SELF_LOG_SUBDOMAINS_OFF: u32 = 1 << 2;
const RESTRICT_SELF_TSYNC: u32 = 1 << 3;
const RESTRICT_SELF_ALL: u32 = RESTRICT_SELF_LOG_SAME_EXEC_OFF
    | RESTRICT_SELF_LOG_NEW_EXEC_ON
    | RESTRICT_SELF_LOG_SUBDOMAINS_OFF
    | RESTRICT_SELF_TSYNC;

/// `sizeof(struct landlock_ruleset_attr)`, and its size in the first version.
const RULESET_ATTR_SIZE: usize = 24;
const RULESET_ATTR_SIZE_MIN: usize = 8;

/// The file behind a ruleset descriptor.
struct RulesetFile {
    ruleset: Arc<Ruleset>,
}

impl FileOps for RulesetFile {
    /// `anon_inode_getfd("[landlock-ruleset]")`: every such file shares the ONE
    /// `anon_inodefs` inode (`fs/anon_inodes.c::anon_inode_inode`), so all of
    /// them report the same `(st_dev, st_ino)`.
    fn ino(&self) -> u64 {
        narf_filesystem::inode_id::anon_inode().ino
    }

    fn anon_name(&self) -> Option<&'static str> {
        Some("[landlock-ruleset]")
    }

    fn inode_attrs(&self) -> narf_filesystem::InodeAttrs {
        narf_filesystem::inode_id::anon_inode().attrs()
    }

    /// `fop_dummy_read`.
    fn read<'a>(
        &'a self,
        _offset: u64,
        _buf: &'a mut [u8],
    ) -> narf_filesystem::FsFuture<'a, usize> {
        alloc::boxed::Box::pin(async { Err(narf_filesystem::FsError::InvalidData) })
    }

    /// `fop_dummy_write`.
    fn write<'a>(&'a self, _offset: u64, _buf: &'a [u8]) -> narf_filesystem::FsFuture<'a, usize> {
        alloc::boxed::Box::pin(async { Err(narf_filesystem::FsError::InvalidData) })
    }

    fn stat(&self) -> narf_filesystem::Stat {
        narf_filesystem::Stat {
            size: 0,
            blocks: 0,
            mode: narf_filesystem::Mode::FILE_RW,
            mtime_cycles: 0,
        }
    }

    fn as_any(&self) -> Option<&dyn core::any::Any> {
        Some(self)
    }
}

fn ruleset_of(file: &dyn FileOps) -> Option<&Arc<Ruleset>> {
    Some(&file.as_any()?.downcast_ref::<RulesetFile>()?.ruleset)
}

/// `get_ruleset_from_fd`.
fn ruleset_from_fd(task: u64, fd: i32) -> Result<Arc<Ruleset>, i64> {
    let file = crate::fd::with_table(task, |table| table.get(fd as u32).map(|e| e.ops.clone()))
        .flatten()
        .ok_or(EBADF)?;
    ruleset_of(&*file).cloned().ok_or(EBADFD)
}

fn finish(ctx: &mut dyn TrapContext, result: Result<u64, i64>) {
    ctx.set_return(match result {
        Ok(value) => SyscallReturn::ok(value),
        Err(errno) => err(errno),
    });
}

/// `landlock_create_ruleset(attr, size, flags)`.
pub fn sys_landlock_create_ruleset(ctx: &mut dyn TrapContext) {
    let args = *ctx.args();
    let result = create_ruleset(args.arg0, args.arg1, args.arg2 as u32);
    finish(ctx, result);
}

fn create_ruleset(attr: u64, size: u64, flags: u32) -> Result<u64, i64> {
    if flags != 0 {
        if attr != 0 || size != 0 {
            return Err(EINVAL);
        }
        return match flags {
            CREATE_RULESET_VERSION => Ok(ABI_VERSION),
            CREATE_RULESET_ERRATA => Ok(ERRATA),
            _ => Err(EINVAL),
        };
    }
    let handled = copy_ruleset_attr(attr, size)?;
    let fits = |value: u64, all: u32| u32::try_from(value).is_ok_and(|value| value & !all == 0);
    let [fs, net, scoped] = handled;
    if !fits(fs, access_fs::ALL) || !fits(net, access_net::ALL) || !fits(scoped, scope::ALL) {
        return Err(EINVAL);
    }
    // `landlock_create_ruleset`: one that handles nothing is of no use.
    if handled == [0; 3] {
        return Err(ENOMSG);
    }
    let ruleset = Arc::new(Ruleset {
        handled: Handled {
            fs: fs as u32,
            net: net as u32,
            scope: scoped as u32,
        },
        rules: IrqSafeSpinLock::new(Arc::new(Rules::default())),
    });
    let entry = crate::fd::FdEntry {
        ops: TcbArc::new(RulesetFile { ruleset }),
        offset: 0,
        flags: crate::fd::FD_CLOEXEC,
        status_flags: crate::fd::O_RDWR,
    };
    crate::fd::install(current_task_id(), entry)
        .map(u64::from)
        .ok_or(EMFILE)
}

/// `copy_min_struct_from_user`: the fields of `struct landlock_ruleset_attr`,
/// with zeros for the ones that the program does not know. The ones that this
/// kernel does not know must be zero.
fn copy_ruleset_attr(attr: u64, size: u64) -> Result<[u64; 3], i64> {
    if attr == 0 {
        return Err(EFAULT);
    }
    let size = usize::try_from(size).unwrap_or(usize::MAX);
    if size < RULESET_ATTR_SIZE_MIN {
        return Err(EINVAL);
    }
    if size > 4096 {
        return Err(E2BIG);
    }
    // SAFETY: `copy_from_user_vec` validates the whole range.
    let mut bytes = unsafe { copy_from_user_vec(attr, size) }.map_err(|errno| errno as i64)?;
    if bytes.iter().skip(RULESET_ATTR_SIZE).any(|&byte| byte != 0) {
        return Err(E2BIG);
    }
    bytes.resize(RULESET_ATTR_SIZE, 0);
    let mut fields = [0; 3];
    for (field, raw) in fields.iter_mut().zip(bytes.chunks_exact(8)) {
        let mut word = [0; 8];
        word.copy_from_slice(raw);
        *field = u64::from_ne_bytes(word);
    }
    Ok(fields)
}

/// `landlock_add_rule(ruleset_fd, rule_type, rule_attr, flags)`.
pub fn sys_landlock_add_rule(ctx: &mut dyn TrapContext) {
    let args = *ctx.args();
    let result = add_rule(
        args.arg0 as i32,
        args.arg1 as u32,
        args.arg2,
        args.arg3 as u32,
    );
    finish(ctx, result.map(|()| 0));
}

fn add_rule(ruleset_fd: i32, rule_type: u32, attr: u64, flags: u32) -> Result<(), i64> {
    if flags != 0 {
        return Err(EINVAL);
    }
    let task = current_task_id();
    let ruleset = ruleset_from_fd(task, ruleset_fd)?;
    match rule_type {
        RULE_PATH_BENEATH => add_path_rule(task, &ruleset, attr),
        RULE_NET_PORT => add_port_rule(&ruleset, attr),
        _ => Err(EINVAL),
    }
}

/// The rights that a rule allows, if the ruleset handles them all.
fn checked_rights(allowed: u64, handled: u32) -> Result<u32, i64> {
    // Rules only ever allow, so an empty one would do nothing.
    if allowed == 0 {
        return Err(ENOMSG);
    }
    u32::try_from(allowed)
        .ok()
        .filter(|allowed| allowed & !handled == 0)
        .ok_or(EINVAL)
}

/// `add_rule_path_beneath`: `struct landlock_path_beneath_attr` is packed, a
/// `__u64 allowed_access` and an `__s32 parent_fd`.
fn add_path_rule(task: u64, ruleset: &Ruleset, attr: u64) -> Result<(), i64> {
    // SAFETY: `copy_from_user_vec` validates the whole range.
    let bytes = unsafe { copy_from_user_vec(attr, 12) }.map_err(|_| EFAULT)?;
    let (mut access, mut fd) = ([0; 8], [0; 4]);
    access.copy_from_slice(&bytes[..8]);
    fd.copy_from_slice(&bytes[8..]);
    let allowed = checked_rights(u64::from_ne_bytes(access), ruleset.handled.fs)?;
    let (node, object, is_dir) = node_from_fd(task, i32::from_ne_bytes(fd))?;
    if !is_dir && allowed & !access_fs::FILE != 0 {
        return Err(EINVAL);
    }
    let object = match object {
        Object::Gone => return Ok(()),
        Object::Unique => None,
        Object::Held(hold) => Some(hold),
    };
    // A second rule for the same inode adds to the first. `object` outlives the
    // lock, so that no file is let go under it.
    ruleset.change(|rules| {
        let rule = rules
            .inodes
            .entry(node.clone())
            .or_insert_with(|| InodeRule {
                allowed: 0,
                _object: object.clone(),
            });
        rule.allowed |= allowed;
    });
    Ok(())
}

/// What keeps the inode of a rule.
enum Object {
    /// A device, pipe or socket whose name was removed. No path leads to one, so
    /// a rule for it is of no use.
    Gone,
    /// A pseudoterminal. To hold it would keep it open, and no other one ever
    /// gets its key.
    Unique,
    Held(Arc<InodeHold>),
}

/// `get_path_from_fd` and `get_inode_object`: what the open file `fd` is, and
/// whether that is a directory. An `O_PATH` descriptor will do.
fn node_from_fd(task: u64, fd: i32) -> Result<(Node, Object, bool), i64> {
    let (file, description) = crate::fd::with_table(task, |table| {
        let file = table.get(fd as u32)?.ops.clone();
        Some((file, table.description(fd as u32)?))
    })
    .flatten()
    .ok_or(EBADF)?;
    // Rulesets, pipes, sockets, anonymous memory and the like are on no mount
    // that a path could lead to.
    if super::is_internal(&*file) {
        return Err(EBADFD);
    }
    let dir = file.as_dir();
    let kind = file.stat().mode.file_type;
    let is_dir = dir.is_some() || kind == FileType::Dir;
    // What `fsmount` and `open_tree` return is on its mount, attached or not.
    if let Some(fs) = crate::mount_api::detached_mount(&*file) {
        let superblock = narf_filesystem::active_of(&*fs).ok_or(EBADFD)?;
        let node = |found: Found<'_>| path::root_node(&superblock, &*fs, found);
        let (node, inode) = match dir {
            Some(dir) => (node(Found::Dir(&*dir)), HeldInode::Dir(dir)),
            None => {
                let file = fs.root_file().ok_or(EBADFD)?;
                (node(Found::File(&*file)), HeldInode::File(file))
            }
        };
        let object = Arc::new(superblock.hold_inode(inode));
        return Ok((node, Object::Held(object), is_dir));
    }
    let superblock = description.mount_reference().ok_or(EBADFD)?;
    let name = description.name().ok_or(EBADFD)?;
    let inode = match dir {
        // An open device, pipe or socket is not the filesystem's object, and
        // holding it would keep it open.
        None if kind != FileType::File => {
            path::in_filesystem(&name.path, &*file).map(HeldInode::File)
        }
        _ => Some(HeldInode::of_file(TcbArc::clone(&file))),
    };
    let found = match &inode {
        Some(HeldInode::Dir(dir)) => Found::Dir(&**dir),
        Some(HeldInode::File(file)) => Found::File(&**file),
        None => Found::File(&*file),
    };
    let key = path::key_of(found);
    let node = if key.ino == 0 {
        // Named by its place, so that has to be looked up.
        path::nodes_of(&name.path, found)
            .and_then(|nodes| nodes.into_iter().next())
            .ok_or(EBADFD)?
    } else {
        Node::Inode {
            superblock: TcbArc::as_ptr(&superblock) as usize,
            key,
        }
    };
    let object = match inode {
        None => Object::Gone,
        Some(HeldInode::File(file)) if file.tty_id().is_some() => Object::Unique,
        Some(inode) => Object::Held(Arc::new(superblock.hold_inode(inode))),
    };
    Ok((node, object, is_dir))
}

/// `add_rule_net_port`: `struct landlock_net_port_attr` is a
/// `__u64 allowed_access` and a `__u64 port`, in host byte order.
fn add_port_rule(ruleset: &Ruleset, attr: u64) -> Result<(), i64> {
    // SAFETY: `copy_from_user_vec` validates the whole range.
    let bytes = unsafe { copy_from_user_vec(attr, 16) }.map_err(|_| EFAULT)?;
    let (mut access, mut port) = ([0; 8], [0; 8]);
    access.copy_from_slice(&bytes[..8]);
    port.copy_from_slice(&bytes[8..]);
    let allowed = checked_rights(u64::from_ne_bytes(access), ruleset.handled.net)?;
    let port = u16::try_from(u64::from_ne_bytes(port)).map_err(|_| EINVAL)?;
    ruleset.change(|rules| *rules.ports.entry(port).or_default() |= allowed);
    Ok(())
}

/// `landlock_restrict_self(ruleset_fd, flags)`.
pub fn sys_landlock_restrict_self(ctx: &mut dyn TrapContext) {
    let args = *ctx.args();
    let result = restrict_self(args.arg0 as i32, args.arg1 as u32);
    finish(ctx, result.map(|()| 0));
}

/// Held while a domain is given to the threads of a process, so that two of
/// them cannot each undo the other's.
static RESTRICTING: IrqSafeSpinLock<()> = IrqSafeSpinLock::new(());

fn restrict_self(ruleset_fd: i32, flags: u32) -> Result<(), i64> {
    let task = current_task_id();
    // Otherwise a set-user-ID program could be started with fewer rights than
    // it relies on having.
    let no_new_privs = crate::handlers::task_no_new_privs(task);
    if !no_new_privs && !task_capable_in_own_ns(task, CAP_SYS_ADMIN) {
        return Err(EPERM);
    }
    if flags & !RESTRICT_SELF_ALL != 0 {
        return Err(EINVAL);
    }
    let sync = flags & RESTRICT_SELF_TSYNC != 0;
    // Only this flag, which is about what gets logged, does without a ruleset.
    let ruleset =
        if ruleset_fd == -1 && flags & !RESTRICT_SELF_TSYNC == RESTRICT_SELF_LOG_SUBDOMAINS_OFF {
            None
        } else {
            Some(ruleset_from_fd(task, ruleset_fd)?)
        };
    // Kept until the end, so that no rule is let go under a lock.
    let layer = ruleset.map(|ruleset| (ruleset.handled, Arc::clone(&ruleset.rules.lock())));
    // No other thread is in an exec that has asked for its `no_new_privs`
    // already. Killed, this one does not see the error.
    let _guard = if sync {
        Some(crate::exec_lock::CredGuard::lock_killable(task).map_err(|_| EINTR)?)
    } else {
        None
    };
    let replaced = {
        let _restricting = RESTRICTING.lock();
        let mut domain = super::domain_of(task);
        if let Some((handled, rules)) = &layer {
            let merged = Domain::merge(domain, *handled, rules)?;
            USED.store(true, core::sync::atomic::Ordering::Release);
            domain = Some(merged);
        }
        let mut replaced = alloc::vec![crate::cred::set_landlock(task, domain.clone())];
        if sync {
            restrict_siblings(task, &domain, no_new_privs, &mut replaced);
        }
        replaced
    };
    // Outside the lock: a domain holds files.
    drop(replaced);
    Ok(())
}

/// `landlock_restrict_sibling_threads`: give every other thread of the process
/// of `task` its `domain`, whatever they had.
///
/// A thread that is being created has the domain of its creator, and it is in
/// the thread group before it copies that. So the group is gone through until
/// nobody in it is left without the domain.
fn restrict_siblings(
    task: u64,
    domain: &Option<Arc<Domain>>,
    no_new_privs: bool,
    replaced: &mut Vec<Option<Arc<Cred>>>,
) {
    use crate::handlers::{
        task_is_exiting, task_set_no_new_privs, task_to_pid_raw, thread_group_members,
    };
    let pid = task_to_pid_raw(task).unwrap_or(task);
    let is_same = |other: &Option<Arc<Domain>>| {
        let address = |domain: &Option<Arc<Domain>>| domain.as_ref().map(Arc::as_ptr);
        address(other) == address(domain)
    };
    loop {
        let mut found = false;
        for thread in thread_group_members(pid) {
            if thread == task || task_is_exiting(thread) {
                continue;
            }
            if no_new_privs {
                task_set_no_new_privs(thread);
            }
            if !is_same(&crate::cred::landlock(thread)) {
                // Nothing to do for a thread that is gone.
                if let Some(old) = crate::cred::set_thread_landlock(thread, domain.clone()) {
                    found = true;
                    replaced.push(old);
                }
            }
        }
        if !found {
            return;
        }
    }
}
