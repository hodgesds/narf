// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

// ── Per-task cwd state ────────────────────────────────────────────
//
// Storage shape mirrors the other per-task tables in this file:
// a `BTreeMap<task_id, String>` behind an `IrqSafeSpinLock` with
// an explicit init hook + a test-reset hook. Lifecycle is
// independent of the fd table — agent B owns fd-table extensions
// in `fd.rs`; this state lives in handlers.rs to keep the
// ownership boundary clean.
//
// Default cwd is `/`. Stage-4 first cut: absolute paths only.
// Relative-path resolution + the `*at(2)` family land later;
// today the kernel just records the string the user supplied.

// ── Per-task sharded map (cwd / chroot-root / brk) ──────────────────
//
// These are consulted on hot path-resolution and heap-growth syscalls (every
// path-taking syscall reads the cwd + chroot prefix; brk reads/writes its top),
// so a single global lock bounced one cache line between every CPU. Shard
// 64-way by task id (same transform as the signal / futex tables): a given
// task always hits one shard, but unrelated tasks on other CPUs no longer
// contend.
const TASK_MAP_SHARDS: usize = 64;

#[repr(align(64))]
struct TaskMapShard<V> {
    map: narf_lib::sync::IrqSafeSpinLock<Option<BTreeMap<u64, V>>>,
}

impl<V> TaskMapShard<V> {
    const fn new() -> Self {
        Self {
            map: narf_lib::sync::IrqSafeSpinLock::new(None),
        }
    }
}

type TaskMapTable<V> = [TaskMapShard<V>; TASK_MAP_SHARDS];

#[inline]
fn task_map_shard(task: u64) -> usize {
    task as usize & (TASK_MAP_SHARDS - 1)
}

fn task_map_init<V>(table: &TaskMapTable<V>) {
    for s in table {
        *s.map.lock() = Some(BTreeMap::new());
    }
}

fn task_map_get<V: Clone>(table: &TaskMapTable<V>, task: u64) -> Option<V> {
    table[task_map_shard(task)]
        .map
        .lock()
        .as_ref()
        .and_then(|m| m.get(&task).cloned())
}

fn task_map_set<V>(table: &TaskMapTable<V>, task: u64, val: V) {
    table[task_map_shard(task)]
        .map
        .lock()
        .get_or_insert_with(BTreeMap::new)
        .insert(task, val);
}

fn task_map_remove<V>(table: &TaskMapTable<V>, task: u64) {
    if let Some(m) = table[task_map_shard(task)].map.lock().as_mut() {
        m.remove(&task);
    }
}

/// fork/clone inheritance: copy `parent`'s entry to `child` (which may be in a
/// different shard). No-op if the parent has no entry.
fn task_map_fork<V: Clone>(table: &TaskMapTable<V>, parent: u64, child: u64) {
    if let Some(v) = task_map_get(table, parent) {
        task_map_set(table, child, v);
    }
}

static CWD_TABLE: TaskMapTable<alloc::string::String> =
    [const { TaskMapShard::new() }; TASK_MAP_SHARDS];

/// The mounts an fs_struct's root and cwd are on — the `mnt` of Linux's
/// `fs->root` and `fs->pwd`, each a reference on its mount and through it
/// on the superblock. A lazily detached filesystem a task still has as its
/// root or cwd is not synced and torn down until the task leaves it
/// (`chdir`, `chroot`) or its last fs_struct user exits (`free_fs_struct`).
/// Keyed like [`CWD_TABLE`]; `None` is the initial root, which nothing
/// unmounts.
#[derive(Clone, Default)]
struct FsMounts {
    root: Option<alloc::sync::Arc<narf_filesystem::SuperActive>>,
    pwd: Option<alloc::sync::Arc<narf_filesystem::SuperActive>>,
}

static FS_MOUNTS_TABLE: TaskMapTable<FsMounts> = [const { TaskMapShard::new() }; TASK_MAP_SHARDS];

/// Linux `struct path`: the dentry half and the mount half, pinned.
///
/// `dentry` keeps the directory itself alive across rename/unlink
/// (`unhash` marks it dead without freeing it); `mount_id` names the
/// attachment it belongs to — disambiguating bind mounts of one
/// superblock, and naming the mount for umount-EBUSY and for `..`-up
/// past a detached root; `active` is the superblock pin, the existing
/// [`FsMounts`] half, unchanged.
///
/// L2 dual-writes these alongside the string tables. `getcwd` and
/// `/proc/<pid>/{cwd,root}` now render from the pins when they can
/// answer, with the strings as fallback until L6 deletes them.
/// Refs #3177.
#[derive(Clone, Debug)]
pub struct FsPath {
    /// The directory itself.
    pub dentry: alloc::sync::Arc<narf_filesystem::Dentry>,
    /// Which attachment the dentry belongs to.
    pub mount_id: u64,
    /// The superblock pin — `None` is the initial root, which nothing unmounts.
    pub active: Option<alloc::sync::Arc<narf_filesystem::SuperActive>>,
}

/// One fs_struct's two pins, keyed by [`fs_key`] exactly as the three
/// string tables are today.
#[derive(Clone, Debug)]
pub struct FsPaths {
    /// `None` = the initial root, as `ROOT_DIR_TABLE` has it today.
    pub root: Option<FsPath>,
    pub pwd: FsPath,
}

static FS_PATH_TABLE: TaskMapTable<FsPaths> = [const { TaskMapShard::new() }; TASK_MAP_SHARDS];

/// Remove `task`'s entry from `table` and hand it back, so the caller drops
/// it outside the shard lock (a superblock reference may be the last).
fn task_map_take<V>(table: &TaskMapTable<V>, task: u64) -> Option<V> {
    table[task_map_shard(task)]
        .map
        .lock()
        .as_mut()
        .and_then(|m| m.remove(&task))
}

/// Replace the root (`root`) or cwd (`!root`) mount reference of the
/// fs_struct keyed `key`; the previous one is released outside the lock.
fn set_fs_mount_key(
    key: u64,
    root: bool,
    active: Option<alloc::sync::Arc<narf_filesystem::SuperActive>>,
) {
    let previous = {
        let mut shard = FS_MOUNTS_TABLE[task_map_shard(key)].map.lock();
        let mounts = shard
            .get_or_insert_with(BTreeMap::new)
            .entry(key)
            .or_default();
        let slot = if root {
            &mut mounts.root
        } else {
            &mut mounts.pwd
        };
        core::mem::replace(slot, active)
    };
    drop(previous);
}

/// The superblock reference of the mount covering the host-absolute `path`
/// in `task`'s mount namespace — the `mnt` of a `struct path` there.
pub(crate) fn mount_active_at(
    task: u64,
    path: &str,
) -> Option<alloc::sync::Arc<narf_filesystem::SuperActive>> {
    mount_reference_at(task, path).map(|(_, _, active)| active)
}

/// The mount covering the host-absolute `path` in `task`'s mount namespace, or
/// the one that the walk of a [`CheckedPath`] of the calling task ended on: its
/// id, whether `path` is the root of it, and its superblock reference.
pub(crate) fn mount_reference_at(
    task: u64,
    path: &str,
) -> Option<(u64, bool, alloc::sync::Arc<narf_filesystem::SuperActive>)> {
    if task == current_task_id() {
        if let Some(place) = checked_path::place_of(path) {
            return Some(place.mount_reference());
        }
    }
    match mount_namespace_of(task) {
        Some(ns) => ns.mount_reference_at(path),
        None => narf_filesystem::registry().mount_reference_at(path),
    }
}

/// `touch_atime` of the file `ops`, found at the host-absolute `path` in the
/// calling task's mount namespace: a link that was read, or a program that
/// `open_exec` opened.
pub(crate) fn accessed_at(ops: &dyn narf_filesystem::FileOps, path: &str) {
    // Which mount it is does not matter to a filesystem that keeps none, as
    // procfs with its links.
    if ops.atime_needs_update(false) {
        let writable = || {
            mount_active_at(current_task_id(), path)
                .is_some_and(|active| active.sb_flags() & narf_filesystem::sb_flags::RDONLY == 0)
        };
        narf_filesystem::atime::touch_atime(ops, current_mount_flags_at(path), writable);
    }
}

/// Make `user_abs` (chroot-relative) `task`'s cwd, on the mount `active` —
/// `set_fs_pwd`. Every task sharing its fs_struct sees the change.
///
/// `pin` is the resolved directory (`resolve_dir_dentry_absolute`), dual-
/// written alongside the string cwd (Refs #3177). `None` — the dentry walk
/// failed after validation, a rename/unlink racing the install — leaves
/// the previous pin in place; the strings stay authoritative.
pub(crate) fn set_fs_pwd(
    task: u64,
    user_abs: alloc::string::String,
    active: Option<alloc::sync::Arc<narf_filesystem::SuperActive>>,
    pin: Option<(alloc::sync::Arc<narf_filesystem::Dentry>, u64)>,
) {
    let key = fs_key(task);
    task_map_set(&CWD_TABLE, key, user_abs);
    set_fs_mount_key(key, false, active.clone());
    if let Some((dentry, mount_id)) = pin {
        set_pwd_pin_key(
            key,
            FsPath {
                dentry,
                mount_id,
                active,
            },
        );
    }
}

// ── personality(2) — the per-task execution domain ───────────────────
//
// `current->personality` (`include/uapi/linux/personality.h`). NARF
// implements only the PER_LINUX domain, but the FLAG half of the word is not
// about emulating another Unix: `ADDR_NO_RANDOMIZE` and `READ_IMPLIES_EXEC`
// change how this kernel lays out and protects memory, and both are things
// NARF can honour.

/// `ADDR_NO_RANDOMIZE` — lay the address space out without randomisation.
/// What `setarch -R` / `setarch --addr-no-randomize` sets, and what a
/// debugger or a crash-reproduction harness needs.
pub(crate) const ADDR_NO_RANDOMIZE: u32 = 0x0004_0000;
/// `READ_IMPLIES_EXEC` — a readable mapping is also executable.
pub(crate) const READ_IMPLIES_EXEC: u32 = 0x0040_0000;
static PERSONALITY_TABLE: TaskMapTable<u32> = [const { TaskMapShard::new() }; TASK_MAP_SHARDS];

/// `current->personality`. Absent means PER_LINUX with no flags, which is
/// every task until one asks for something else.
pub(crate) fn read_personality(task: u64) -> u32 {
    task_map_get(&PERSONALITY_TABLE, task).unwrap_or(0)
}

/// Install `persona` on `task` (`kernel/exec_domain.c::set_personality`,
/// which assigns the whole word — there is no per-bit validation, and an
/// unknown domain in the low byte is simply remembered).
pub(crate) fn write_personality(task: u64, persona: u32) {
    task_map_set(&PERSONALITY_TABLE, task, persona);
}

/// The calling task's personality.
pub(crate) fn current_personality() -> u32 {
    read_personality(current_task_id())
}

/// Should this task's address space be randomised?
///
/// Linux folds the two questions together in `load_elf_binary`:
///
/// ```text
/// if (!(current->personality & ADDR_NO_RANDOMIZE) && randomize_va_space)
///         current->flags |= PF_RANDOMIZE;
/// ```
///
/// — the global `randomize_va_space` sysctl AND the per-task opt-out, which
/// is why `setarch -R` works on a kernel with ASLR on. NARF had only the
/// global half ([`narf_memory::kaslr::user_aslr_enabled`]), so a task that
/// asked for a fixed layout was randomised anyway and `personality(2)`
/// reported success for it.
pub(crate) fn randomize_user_layout() -> bool {
    // Whoever causes a kernel helper has no say in its layout either.
    let is_wanted = || current_personality() & ADDR_NO_RANDOMIZE == 0;
    narf_memory::kaslr::user_aslr_enabled()
        && (crate::umh::walks_as_kernel(current_task_id()) || is_wanted())
}

/// `arch/x86/kernel/process_64.c::set_personality_64bit`, the SET_PERSONALITY
/// an x86_64 ELF exec runs:
///
/// ```text
/// current->personality &= ~READ_IMPLIES_EXEC;
/// ```
///
/// Everything else — ADDR_NO_RANDOMIZE above all — survives `execve`, which
/// is the whole reason `setarch -R prog` affects `prog` rather than the
/// `setarch` process that exits immediately after.
///
/// (`elf_read_implies_exec` can put the bit BACK for a binary with an
/// executable stack, but on x86_64 it is `mmap_is_ia32() && ...` — false for
/// every 64-bit image, so a 64-bit exec always clears it.)
pub(crate) fn personality_exec(task: u64) {
    let persona = read_personality(task);
    if persona & READ_IMPLIES_EXEC != 0 {
        write_personality(task, persona & !READ_IMPLIES_EXEC);
    }
}

/// [`personality_exec`] for the image just loaded into `new_as`. An IA-32
/// image (`AddressSpace::is_compat32_layout`) goes through
/// `set_personality_ia32` instead, which leaves READ_IMPLIES_EXEC as it was,
/// and then `elf_read_implies_exec` — `mmap_is_ia32() && executable_stack ==
/// EXSTACK_DEFAULT` — sets it for an image without PT_GNU_STACK (recorded by
/// the loader in `compat32::mm`).
pub(crate) fn personality_exec_image(task: u64, new_as: &AddressSpace) {
    #[cfg(target_arch = "x86_64")]
    if new_as.is_compat32_layout() {
        let wants =
            crate::compat32::mm::lookup(new_as.identity()).is_some_and(|mm| mm.read_implies_exec);
        if wants {
            write_personality(task, read_personality(task) | READ_IMPLIES_EXEC);
        }
        return;
    }
    let _ = new_as;
    personality_exec(task);
}

/// `fork(2)` inheritance: the child gets the parent's personality, as it
/// gets the whole `task_struct` it was copied from.
pub fn personality_fork(parent: u64, child: u64) {
    task_map_fork(&PERSONALITY_TABLE, parent, child);
}

/// Initialise the per-task personality registry.
pub fn personality_init() {
    task_map_init(&PERSONALITY_TABLE);
}

/// Reset the registry — test hook.
#[doc(hidden)]
pub fn __test_personality_reset() {
    task_map_init(&PERSONALITY_TABLE);
}

/// `/proc/<pid>/personality` — the hex word, as `proc_pid_personality` prints
/// it. Takes a Linux PID, not a TaskId: this is the procfs hook.
pub fn personality_of_pid(pid: u64) -> u32 {
    read_personality(proc_pid_to_tid(pid))
}

/// Initialise the per-task cwd registry. Boot calls this once
/// before any user task can issue `Syscall::Chdir` / `Getcwd`.
pub fn cwd_init() {
    task_map_init(&CWD_TABLE);
    task_map_init(&FS_MOUNTS_TABLE);
    task_map_init(&FS_PATH_TABLE);
}

/// Reset the registry — test hook. Drops every per-task entry.
#[doc(hidden)]
pub fn __test_cwd_reset() {
    task_map_init(&CWD_TABLE);
    task_map_init(&FS_KEY_TABLE);
    *FS_SHARING.lock() = FsSharing::new();
    // The references go after the shard locks: one may be a superblock's last.
    let mut released = alloc::vec::Vec::new();
    for shard in &FS_MOUNTS_TABLE {
        released.push(shard.map.lock().replace(BTreeMap::new()));
    }
    drop(released);
    // The pins go the same way: an entry holds a superblock reference
    // through its `active`, which may be the last one.
    let mut released_pins = alloc::vec::Vec::new();
    for shard in &FS_PATH_TABLE {
        released_pins.push(shard.map.lock().replace(BTreeMap::new()));
    }
    drop(released_pins);
}

// ── fs_struct sharing (CLONE_FS) ────────────────────────────────────
//
// Linux keeps a task's root and cwd in `struct fs_struct`, which
// `copy_fs` SHARES under CLONE_FS (`fs->users++`) and copies otherwise.
// Every pthread shares it, and Chromium's sandbox depends on it:
// `ChrootToSafeEmptyDir` has a CLONE_FS|CLONE_VFORK child chroot into
// `/proc/self/fdinfo/` so the PARENT's root moves, then CHECKs that
// "/proc" no longer resolves.
//
// `CWD_TABLE`, `ROOT_DIR_TABLE` and `UMASK_TABLE` are keyed by an fs key
// rather than by task. A task's key is its own id until it shares another
// task's fs_struct (CLONE_FS) or re-keys a private copy (unshare). Ids
// allocated for re-keyed copies live above every scheduler task id.

/// Task → fs key, for tasks whose key is not their own id.
static FS_KEY_TABLE: TaskMapTable<u64> = [const { TaskMapShard::new() }; TASK_MAP_SHARDS];

/// Who uses which fs_struct. Changes only at clone, unshare, exec and exit, so
/// a single lock is enough and keeps what they do consistent with each other.
static FS_SHARING: narf_lib::sync::IrqSafeSpinLock<FsSharing> =
    narf_lib::sync::IrqSafeSpinLock::new(FsSharing::new());

struct FsSharing {
    /// fs key → the tasks that use it (`fs->users` of them), recorded only
    /// above one: an absent key has exactly one user.
    users: BTreeMap<u64, alloc::collections::BTreeSet<u64>>,
    /// The keys with `fs->in_exec` set (see [`FsExec`]).
    in_exec: alloc::collections::BTreeSet<u64>,
}

impl FsSharing {
    const fn new() -> Self {
        Self {
            users: BTreeMap::new(),
            in_exec: alloc::collections::BTreeSet::new(),
        }
    }

    /// `fs->users++`: `child` uses the fs_struct `key`, which `parent` has.
    fn join(&mut self, key: u64, parent: u64, child: u64) {
        self.users
            .entry(key)
            .or_insert_with(|| alloc::collections::BTreeSet::from([parent]))
            .insert(child);
        task_map_set(&FS_KEY_TABLE, child, key);
    }

    /// `--fs->users`: `task` uses the fs_struct `key` no more. False if nobody
    /// else does.
    fn leave(&mut self, key: u64, task: u64) -> bool {
        let Some(users) = self.users.get_mut(&key) else {
            return false;
        };
        users.remove(&task);
        if users.len() <= 1 {
            self.users.remove(&key);
        }
        true
    }
}

/// Next key for a re-keyed private fs_struct (`unshare(CLONE_FS)` of a
/// shared one). Disjoint from scheduler task ids, which never reach 2^62.
static FS_KEY_NEXT: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(1 << 62);

/// The fs_struct key `task` resolves its root and cwd through.
#[inline]
fn fs_key(task: u64) -> u64 {
    task_map_get(&FS_KEY_TABLE, task).unwrap_or(task)
}

/// Copy the root, cwd and umask behind `from` into the fs_struct keyed `to`,
/// with a reference on each of their mounts and on each of their dentries
/// (`copy_fs_struct`'s `path_get`s).
fn fs_copy_entries(from: u64, to: u64) {
    if let Some(m) = UMASK_TABLE.lock().as_mut() {
        if let Some(umask) = m.get(&from).copied() {
            m.insert(to, umask);
        }
    }
    task_map_fork(&CWD_TABLE, from, to);
    if let Some(root) = root_dir_key_prefix(from) {
        set_root_dir_key(to, root);
    }
    task_map_fork(&FS_MOUNTS_TABLE, from, to);
    task_map_fork(&FS_PATH_TABLE, from, to);
}

/// Drop the root, cwd and umask of an fs_struct nobody uses any more, and the
/// references they hold on their mounts and dentries (`free_fs_struct`'s
/// `path_put`s).
fn fs_drop_entries(key: u64) {
    if let Some(m) = UMASK_TABLE.lock().as_mut() {
        m.remove(&key);
    }
    task_map_remove(&CWD_TABLE, key);
    remove_root_dir_key(key);
    drop(task_map_take(&FS_MOUNTS_TABLE, key));
    drop(task_map_take(&FS_PATH_TABLE, key));
}

/// `copy_fs`: under CLONE_FS the child shares the parent's fs_struct;
/// otherwise it gets a copy of the parent's root and cwd.
pub fn fs_fork(parent: u64, child: u64, share: bool) {
    let key = fs_key(parent);
    if share {
        FS_SHARING.lock().join(key, parent, child);
    } else {
        fs_copy_entries(key, child);
    }
}

/// [`fs_fork`] for a clone(2) under CLONE_FS, which [`fs_in_exec`] has let
/// pass. An exec by another thread may have begun since; what it has counted
/// stays right, as the child then gets a copy.
fn fs_clone(parent: u64, child: u64) {
    let key = fs_key(parent);
    {
        let mut sharing = FS_SHARING.lock();
        if !sharing.in_exec.contains(&key) {
            sharing.join(key, parent, child);
            return;
        }
    }
    fs_copy_entries(key, child);
}

/// `copy_fs`: `if (fs->in_exec) return -EAGAIN;`, under CLONE_FS.
fn fs_in_exec(task: u64) -> bool {
    let key = fs_key(task);
    FS_SHARING.lock().in_exec.contains(&key)
}

/// What `check_unsafe_exec` finds out about the fs_struct of a task that
/// begins an exec:
///
/// ```text
/// n_fs = 1;
/// for_other_threads(p, t) { if (t->fs == p->fs) n_fs++; }
/// /* "users" and "in_exec" locked for copy_fs() */
/// if (p->fs->users > n_fs) bprm->unsafe |= LSM_UNSAFE_SHARE;
/// else                     p->fs->in_exec = 1;
/// ```
///
/// While this lives, no clone makes another process a user of an fs_struct
/// that had none but the threads of this one. They are gone when the new
/// program starts.
pub(crate) struct FsExec {
    /// The fs_struct marked `in_exec`; `None` if another process uses it.
    marked: Option<u64>,
}

impl FsExec {
    pub(crate) fn begin(task: u64) -> Self {
        let key = fs_key(task);
        let process = |task: u64| task_to_pid_raw(task).unwrap_or(task);
        let own = process(task);
        let mut sharing = FS_SHARING.lock();
        let shared = (sharing.users.get(&key))
            .is_some_and(|users| users.iter().any(|&user| process(user) != own));
        if shared {
            return Self { marked: None };
        }
        sharing.in_exec.insert(key);
        Self { marked: Some(key) }
    }

    /// `LSM_UNSAFE_SHARE`: another process can move the root and the working
    /// directory of the new program and change its umask.
    pub(crate) fn is_shared(&self) -> bool {
        self.marked.is_none()
    }
}

/// `current->fs->in_exec = 0`, as an exec ends, well or not.
impl Drop for FsExec {
    fn drop(&mut self) {
        if let Some(key) = self.marked {
            FS_SHARING.lock().in_exec.remove(&key);
        }
    }
}

/// `unshare_fs`: give `task` a private copy of a shared fs_struct. A task
/// that is already the only user keeps the one it has.
pub(crate) fn fs_unshare(task: u64) {
    let key = fs_key(task);
    let mut sharing = FS_SHARING.lock();
    if !sharing.leave(key, task) {
        return;
    }
    let fresh = FS_KEY_NEXT.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    fs_copy_entries(key, fresh);
    task_map_set(&FS_KEY_TABLE, task, fresh);
}

/// `current->fs->users != 1`: another task has the same root and working
/// directory as `task`, and would go where `task` takes them. Only `task` itself
/// can change the answer from false to true, by a clone.
#[cfg(feature = "container")]
pub(crate) fn fs_shared(task: u64) -> bool {
    let key = fs_key(task);
    FS_SHARING.lock().users.contains_key(&key)
}

/// Task exit: drop `task`'s use of its fs_struct, and its root/cwd with the
/// last user (`exit_fs` → `free_fs_struct`).
fn fs_release(task: u64) {
    let key = fs_key(task);
    task_map_remove(&FS_KEY_TABLE, task);
    let still_used = {
        let mut sharing = FS_SHARING.lock();
        let still_used = sharing.leave(key, task);
        if !still_used {
            sharing.in_exec.remove(&key);
        }
        still_used
    };
    if !still_used {
        fs_drop_entries(key);
    }
}

/// Number of tasks sharing `task`'s fs_struct (`fs->users`).
#[doc(hidden)]
pub fn __test_fs_users(task: u64) -> u64 {
    let key = fs_key(task);
    (FS_SHARING.lock().users.get(&key)).map_or(1, |users| users.len() as u64)
}

/// Kernel-test teardown for a task created by a fs_struct test.
#[doc(hidden)]
pub fn __test_fs_release(task: u64) {
    fs_release(task);
}

/// Diagnostic: peek the recorded cwd for `task`. Returns the
/// default `"/"` if `task` has never called Chdir.
pub fn cwd_of(task: u64) -> alloc::string::String {
    task_map_get(&CWD_TABLE, fs_key(task)).unwrap_or_else(|| alloc::string::String::from("/"))
}

/// Rewrite `task`'s cwd path (USER-view, chroot-relative — the same frame
/// chdir stores) for a directory that has not changed: `pivot_root` moves the
/// root under it. The cwd keeps the mount reference it has. Every task
/// sharing its fs_struct sees the change.
///
/// The pin is the same directory object, so it stays — but the pin entry
/// must exist for the tables to stay in step, so one is synthesised from
/// the initial mount when the task never chdir'd (Refs #3177).
pub(crate) fn set_cwd(task: u64, path: &str) {
    task_map_set(&CWD_TABLE, fs_key(task), alloc::string::String::from(path));
    ensure_fs_paths(task);
}

/// Move `task`'s cwd onto the directory `pin` of the mount `active`, its path
/// unchanged — `chroot_fs_refs` moving a cwd at the old root onto the new one.
pub(crate) fn set_fs_pwd_mount(
    task: u64,
    active: Option<alloc::sync::Arc<narf_filesystem::SuperActive>>,
    pin: Option<(alloc::sync::Arc<narf_filesystem::Dentry>, u64)>,
) {
    let key = fs_key(task);
    set_fs_mount_key(key, false, active.clone());
    if let Some((dentry, mount_id)) = pin {
        set_pwd_pin_key(
            key,
            FsPath {
                dentry,
                mount_id,
                active,
            },
        );
    }
}

// ── fs_struct pins (Refs #3177) ─────────────────────────────────────
//
// L2 dual-writes the pins alongside the string tables; `getcwd` and
// the proc magic links read them, resolution cuts over in L3, and L6
// deletes the string tables outright.

/// The pinned cwd of `task`'s fs_struct, if one was installed — the
/// `pwd` half of Linux's `fs_struct`.
pub fn pwd_pin(task: u64) -> Option<FsPath> {
    task_map_get(&FS_PATH_TABLE, fs_key(task)).map(|paths| paths.pwd)
}

/// The pinned root of `task`'s fs_struct — `None` when the task sees the
/// initial root (no root pin installed) or has no pin entry at all.
pub fn root_pin(task: u64) -> Option<FsPath> {
    if crate::umh::walks_as_kernel(task) {
        return None;
    }
    task_map_get(&FS_PATH_TABLE, fs_key(task)).and_then(|paths| paths.root)
}

/// Rendering one fs pin to a host-absolute path. `Deleted` is the
/// pin naming a directory (or an ancestor below its mount root) that
/// has been unlinked — Linux `d_unlinked`; `Unavailable` is the pin
/// not being renderable at all (its mount is gone from the task's
/// namespace), which leaves callers on the string fallback.
pub(crate) enum PinRender {
    Path(alloc::string::String),
    Deleted,
    Unavailable,
}

fn mount_link_for_task(task: u64, mount_id: u64) -> Option<narf_filesystem::MountLink> {
    match mount_namespace_of(task) {
        Some(ns) => ns.mount_by_id(mount_id),
        None => narf_filesystem::registry().mount_by_id(mount_id),
    }
}

pub(crate) fn render_pin_host(task: u64, pin: &FsPath) -> PinRender {
    if pin.dentry.is_dropped() {
        return PinRender::Deleted;
    }
    let Some(link) = mount_link_for_task(task, pin.mount_id) else {
        return PinRender::Unavailable;
    };
    match render_dentry_dir(&pin.dentry, &link) {
        Some(host) => PinRender::Path(host),
        None => PinRender::Deleted,
    }
}

/// The reader's root as a host-absolute path, from its root pin when
/// that renders and from the string table otherwise — the frame
/// Linux `d_path()` renders proc magic links in.
fn reader_root_host() -> alloc::string::String {
    let reader = current_task_id();
    if let Some(pin) = root_pin(reader) {
        if let PinRender::Path(host) = render_pin_host(reader, &pin) {
            return host;
        }
    }
    root_dir_prefix(reader).unwrap_or_else(|| alloc::string::String::from("/"))
}

/// Compose the host-absolute spelling of a target-root-relative cwd
/// string under its host-view root string (the string fallback for
/// the proc links when no pin renders).
fn compose_host_path(root: &str, cwd: &str) -> alloc::string::String {
    if cwd == "/" {
        alloc::string::String::from(root)
    } else if root == "/" {
        alloc::string::String::from(cwd)
    } else {
        alloc::format!("{}{}", root.trim_end_matches('/'), cwd)
    }
}

/// Render a host-absolute target in the reader's root frame, with
/// Linux's ` (deleted)` suffix for an unlinked directory.
fn render_proc_link(host: &str, deleted: bool) -> alloc::string::String {
    let mut rendered = d_path_from_root(host, &reader_root_host());
    if deleted {
        rendered.push_str(" (deleted)");
    }
    rendered
}

/// `getcwd` rendered from the pins (Linux `prepend_path(&pwd, &root)`):
/// the cwd dentry's current path, so a renamed cwd reports its new
/// name and a removed cwd is `Deleted` even if the same path was
/// re-created afterwards — the two cases the cwd string cannot
/// express (#3177). `Unavailable` (no pin, lazy-detached mount, cwd
/// outside the root pin) leaves the caller on the string funnel.
pub(crate) enum PinnedCwd {
    Path(alloc::string::String),
    Deleted,
    Unavailable,
}

pub(crate) fn cwd_from_pin(task: u64) -> PinnedCwd {
    let Some(pwd) = pwd_pin(task) else {
        return PinnedCwd::Unavailable;
    };
    if pwd.dentry.is_dropped() {
        return PinnedCwd::Deleted;
    }
    let mount_link = |mount_id: u64| mount_link_for_task(task, mount_id);
    let Some(pwd_link) = mount_link(pwd.mount_id) else {
        return PinnedCwd::Unavailable;
    };
    // `d_path` returning None here means the cwd or an ancestor below
    // the mount root was dropped: Linux's `d_unlinked(pwd.dentry)`
    // ENOENT, decided before any length or copy check.
    let Some(host) = render_dentry_dir(&pwd.dentry, &pwd_link) else {
        return PinnedCwd::Deleted;
    };
    let root_host = match root_pin(task) {
        None => alloc::string::String::from("/"),
        Some(root) => {
            let Some(root_link) = mount_link(root.mount_id) else {
                return PinnedCwd::Unavailable;
            };
            match render_dentry_dir(&root.dentry, &root_link) {
                Some(rendered) => rendered,
                None => return PinnedCwd::Unavailable,
            }
        }
    };
    if root_host == "/" {
        PinnedCwd::Path(host)
    } else if host == root_host {
        PinnedCwd::Path(alloc::string::String::from("/"))
    } else if let Some(rest) = host
        .strip_prefix(root_host.as_str())
        .filter(|rest| rest.starts_with('/'))
    {
        PinnedCwd::Path(alloc::string::String::from(rest))
    } else {
        // Cwd outside the root pin (pivot/chroot edge): the string
        // funnel owns that spelling.
        PinnedCwd::Unavailable
    }
}

/// The pin for the registry's initial mount as `task` sees it: the mount
/// covering `/` in the task's namespace, its root dentry, its id, its
/// superblock pin. This is what a task that never chdir'd or chrooted
/// stands on, so it is the pin a fresh `FsPaths` entry starts with.
/// `None` when no mount covers `/` — a test-only shape; a booted kernel
/// always has one.
fn initial_fs_path(task: u64) -> Option<FsPath> {
    let (dentry, mount_id) = match mount_namespace_of(task) {
        Some(ns) => {
            ns.resolve_absolute_with_root_identity("/", |_fs, root, _rel, (id, _)| (root, id))?
        }
        None => narf_filesystem::registry()
            .resolve_absolute_with_root_identity("/", |_fs, root, _rel, (id, _)| (root, id))?,
    };
    let active = mount_active_at(task, "/");
    Some(FsPath {
        dentry,
        mount_id,
        active,
    })
}

/// Run `f` on the table of `task`'s mount namespace.
fn with_mount_table<R>(task: u64, f: impl FnOnce(&narf_filesystem::VfsRegistry) -> R) -> R {
    match mount_namespace_of(task) {
        Some(ns) => f(ns.store()),
        None => f(narf_filesystem::registry()),
    }
}

/// Where the root of `task`'s mount namespace is, as a host path: `/`, unless a
/// `pivot_root` moved it ([`narf_filesystem::VfsRegistry::namespace_root`]).
fn namespace_root_of(task: u64) -> alloc::string::String {
    with_mount_table(task, narf_filesystem::VfsRegistry::namespace_root)
}

/// The root of `task`'s mount namespace: the mount there and its root
/// directory.
fn namespace_root_path(task: u64) -> Option<FsPath> {
    let mount = with_mount_table(task, narf_filesystem::VfsRegistry::namespace_root_mount)?;
    Some(FsPath {
        dentry: mount.root,
        mount_id: mount.id,
        active: Some(mount.active),
    })
}

/// `current_chrooted`: the root of `task` is not the root of its mount
/// namespace, which is what is on top there.
#[cfg(feature = "container")]
pub(crate) fn task_chrooted(task: u64) -> bool {
    let Some(root) = root_pin(task) else {
        // A root that is known by its name alone, `/` for who never had another.
        let root = root_dir_prefix(task);
        return root.as_deref().unwrap_or("/") != namespace_root_of(task);
    };
    // Where nothing is mounted at the root of the namespace, nobody has it.
    namespace_root_path(task)
        .is_none_or(|top| root.mount_id != top.mount_id || !Arc::ptr_eq(&root.dentry, &top.dentry))
}

/// [`normalize_abs`] of the host path `host`. No `..` leads out of the root of
/// `task`'s mount namespace, or out of one that was it (`follow_dotdot`).
fn normalize_host_path(task: u64, host: &str) -> alloc::string::String {
    if path_has_dotdot(host) {
        let root = with_mount_table(task, |table| table.root_above(host));
        if let Some(rel) = host_path_below(host, &root) {
            return compose_host_path(&root, &normalize_abs(rel));
        }
    }
    normalize_abs(host)
}

/// `copy_mnt_ns`: the root and the working directory of `task`, which has an
/// fs_struct of its own, are on the copies in `ns` of the mounts they were on.
pub(crate) fn move_fs_paths_into_copy(task: u64, ns: &narf_filesystem::MountNamespace) {
    let key = fs_key(task);
    let mut shard = FS_PATH_TABLE[task_map_shard(key)].map.lock();
    let paths = shard.as_mut().and_then(|entries| entries.get_mut(&key));
    let Some(FsPaths { root, pwd }) = paths else {
        return;
    };
    for pin in root.iter_mut().chain(core::iter::once(pwd)) {
        if let Some(copy) = ns.copy_of(pin.mount_id) {
            pin.mount_id = copy;
        }
    }
}

/// Upsert the pwd pin of the fs_struct keyed `key`, preserving the root
/// pin. A new entry starts with `root: None` (the initial root).
fn set_pwd_pin_key(key: u64, pwd: FsPath) {
    let mut shard = FS_PATH_TABLE[task_map_shard(key)].map.lock();
    let entries = shard.get_or_insert_with(BTreeMap::new);
    match entries.get_mut(&key) {
        Some(paths) => paths.pwd = pwd,
        None => {
            entries.insert(key, FsPaths { root: None, pwd });
        }
    }
}

/// Upsert the root pin of the fs_struct keyed `key`, preserving the pwd
/// pin. A new entry starts with the initial pwd pin `initial_pwd` — the
/// task's cwd is `/` on the initial mount until it chdirs. When
/// `initial_pwd` is `None` the entry is left absent and the caller keeps
/// the string-only state.
fn set_root_pin_key(key: u64, root: FsPath, initial_pwd: Option<FsPath>) {
    ensure_fs_paths_key(key, initial_pwd);
    let mut shard = FS_PATH_TABLE[task_map_shard(key)].map.lock();
    if let Some(paths) = shard.as_mut().and_then(|entries| entries.get_mut(&key)) {
        paths.root = Some(root);
    }
}

/// Ensure the fs_struct keyed `key` has a pin entry, synthesising the
/// initial pins when it has none. `initial_pwd` is `None` when the
/// initial mount did not resolve, in which case nothing is created.
fn ensure_fs_paths_key(key: u64, initial_pwd: Option<FsPath>) {
    if task_map_get(&FS_PATH_TABLE, key).is_some() {
        return;
    }
    let Some(pwd) = initial_pwd else {
        return;
    };
    let mut shard = FS_PATH_TABLE[task_map_shard(key)].map.lock();
    let entries = shard.get_or_insert_with(BTreeMap::new);
    entries.entry(key).or_insert(FsPaths { root: None, pwd });
}

/// [`ensure_fs_paths_key`] for a task: the initial pwd pin comes from
/// the task's own namespace.
fn ensure_fs_paths(task: u64) {
    let key = fs_key(task);
    if task_map_get(&FS_PATH_TABLE, key).is_some() {
        return;
    }
    ensure_fs_paths_key(key, initial_fs_path(task));
}

/// Collapse `.`/`..`/empty segments into a clean absolute path.
/// `normalize_abs("/a/./b/../c")` → `/c`; an empty result is `/`.
fn normalize_abs(p: &str) -> alloc::string::String {
    let mut out: alloc::vec::Vec<&str> = alloc::vec::Vec::new();
    for seg in p.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                out.pop();
            }
            s => out.push(s),
        }
    }
    let mut r = alloc::string::String::from("/");
    r.push_str(&out.join("/"));
    r
}

/// Is `path` the path `prefix`, or something beneath it? Both are
/// host-absolute and normalized; `prefix` must carry no trailing slash,
/// except the root, under which everything lies.
///
/// This is the string form of Linux's "is this dentry on that mount"
/// question, and it is what the `umount(2)` busy test and the mount-tree
/// walks are asking.
pub(crate) fn path_at_or_under(path: &str, prefix: &str) -> bool {
    if prefix == "/" {
        return true;
    }
    path == prefix || (path.starts_with(prefix) && path.as_bytes().get(prefix.len()) == Some(&b'/'))
}

/// Which mount table `table` is, to tell it from the others.
fn mount_table_key(table: &narf_filesystem::VfsRegistry) -> usize {
    core::ptr::from_ref(table) as usize
}

/// The keys of every fs_struct in use, by the mount table
/// ([`mount_table_key`]) of the tasks that use it.
fn fs_structs_by_table() -> alloc::collections::BTreeMap<usize, alloc::collections::BTreeSet<u64>> {
    let table_of = |task: u64| match mount_namespace_of(task) {
        Some(ns) => mount_table_key(ns.store()),
        None => mount_table_key(narf_filesystem::registry()),
    };
    let mut structs: alloc::collections::BTreeMap<usize, alloc::collections::BTreeSet<u64>> =
        alloc::collections::BTreeMap::new();
    let mut used = alloc::collections::BTreeSet::new();
    for task in crate::task::task_ids() {
        let key = fs_key(task);
        used.insert(key);
        structs.entry(table_of(task)).or_default().insert(key);
    }
    // A task outside the task table has the fs_struct of its own id.
    let mut others: alloc::vec::Vec<u64> = alloc::vec::Vec::new();
    for shard in &CWD_TABLE {
        others.append(&mut narf_lib::sync::snapshot_pre_reserved(
            || shard.map.lock(),
            |map| map.as_ref().map_or(0, |map| map.len()),
            |map, keys| keys.extend(map.iter().flat_map(|map| map.keys().copied())),
        ));
    }
    for shard in &ROOT_DIR_TABLE {
        others.append(&mut narf_lib::sync::snapshot_pre_reserved(
            || shard.map.lock(),
            |map| map.as_ref().map_or(0, |map| map.len()),
            |map, keys| keys.extend(map.iter().flat_map(|map| map.keys().copied())),
        ));
    }
    for key in others {
        if !used.contains(&key) {
            structs.entry(table_of(key)).or_default().insert(key);
        }
    }
    structs
}

/// The root directories, where they are not `/`, of the tasks in the mount
/// namespace with each of `tables` — see
/// [`narf_filesystem::propagation::install_task_root_hook`].
pub fn task_roots_in(
    tables: &[&narf_filesystem::VfsRegistry],
) -> alloc::vec::Vec<alloc::collections::BTreeSet<alloc::string::String>> {
    if ROOT_DIR_COUNT.load(core::sync::atomic::Ordering::Acquire) == 0 {
        return alloc::vec![alloc::collections::BTreeSet::new(); tables.len()];
    }
    let structs = fs_structs_by_table();
    let roots_of = |table: &&narf_filesystem::VfsRegistry| {
        let keys = structs.get(&mount_table_key(table)).into_iter().flatten();
        keys.filter_map(|&key| root_dir_key_prefix(key))
            .map(|root| alloc::string::String::from(root.trim_end_matches('/')))
            .collect()
    };
    tables.iter().map(roots_of).collect()
}

/// The mounts of `table` that the cwds and roots of the fs_structs `keys` are
/// on, those of the tasks in its namespace. `fs_struct.pwd` and
/// `fs_struct.root` are each a reference on a mount, which is half of why
/// `umount(2)` answers -EBUSY.
///
/// The pins say which mount each was opened on: the path is not enough, as a
/// task on a mount stacked on this one, or beneath it, has the same path.
///
/// LINUX-GAP: a pin names a mount of the table the task was in when it was
/// taken, so once that mount was detached, the mount that the path reaches
/// counts instead.
fn task_dir_mounts(
    table: &narf_filesystem::VfsRegistry,
    keys: Option<&alloc::collections::BTreeSet<u64>>,
) -> alloc::collections::BTreeSet<u64> {
    let mounts = table.mount_ids();
    let mut used = alloc::collections::BTreeSet::new();
    for &key in keys.into_iter().flatten() {
        let pins = task_map_get(&FS_PATH_TABLE, key);
        let mut hold = |pin: Option<u64>, path: &str| {
            let path = path.trim_end_matches('/');
            let reached = || table.mount_id_at(if path.is_empty() { "/" } else { path });
            used.extend(pin.filter(|id| mounts.contains(id)).or_else(reached));
        };
        let root = root_dir_key_prefix(key).unwrap_or_default();
        let root = root.trim_end_matches('/');
        let root_pin = pins.as_ref().and_then(|paths| paths.root.as_ref());
        hold(root_pin.map(|pin| pin.mount_id), root);
        let cwd = task_map_get(&CWD_TABLE, key).unwrap_or_default();
        let pwd_pin = pins.as_ref().map(|paths| paths.pwd.mount_id);
        hold(pwd_pin, &alloc::format!("{root}{cwd}"));
    }
    used
}

/// Is the mount `id`, of a table where `used` are the mounts tasks have their
/// cwd or root on ([`task_dir_mounts`]), one of them?
fn is_task_dir_mount(
    table: &narf_filesystem::VfsRegistry,
    used: &alloc::collections::BTreeSet<u64>,
    id: u64,
) -> bool {
    table.mount_aliases(id).iter().any(|id| used.contains(id))
}

/// Compare a host-view normalized path with one path in the task's chroot
/// view, without allocating the prefixed comparison string.
fn chroot_path_matches(task: u64, path: &str, visible: &str, descendants: bool) -> bool {
    let prefix = root_dir_prefix(task);
    let path = match prefix.as_deref() {
        Some(prefix) if prefix != "/" => match path.strip_prefix(prefix) {
            Some(path) => path,
            None => return false,
        },
        _ => path,
    };
    path == visible
        || (descendants
            && path.starts_with(visible)
            && path.as_bytes().get(visible.len()) == Some(&b'/'))
}

/// Does the procfs path `path` (host-spelled, under `/proc`) traverse a
/// magic link that `nd_jump_link` would follow? Linux refuses only those
/// under `RESOLVE_NO_MAGICLINKS`: entering procfs, or walking its ordinary
/// files and symlinks (`/proc/self`, `/proc/mounts`), is not a jump. A magic
/// link is jumped when it is mid-path, or final and followed.
///
/// The magic links procfs carries: `<pid>/{fd,map_files}/N`, `<pid>/ns/NAME`
/// and `<pid>/{root,cwd,exe}`, each also under `task/<tid>/`.
fn proc_path_crosses_magic_link(task: u64, path: &str, follow_final: bool) -> bool {
    let rel = match root_dir_prefix(task) {
        Some(prefix) if prefix != "/" => path.strip_prefix(prefix.as_str()).unwrap_or(path),
        _ => path,
    };
    let Some(rest) = rel.strip_prefix("/proc") else {
        return false;
    };
    let comps: alloc::vec::Vec<&str> = rest
        .split('/')
        .filter(|c| !c.is_empty() && *c != ".")
        .collect();
    let Some((&owner, mut tail)) = comps.split_first() else {
        return false;
    };
    let is_pid = owner == "self"
        || owner == "thread-self"
        || (!owner.is_empty() && owner.bytes().all(|b| b.is_ascii_digit()));
    if !is_pid {
        return false;
    }
    if let [first, tid, rest @ ..] = tail {
        if *first == "task" && !tid.is_empty() && tid.bytes().all(|b| b.is_ascii_digit()) {
            tail = rest;
        }
    }
    let magic_at = match tail {
        [dir, _, ..] if matches!(*dir, "fd" | "map_files" | "ns") => 1,
        [leaf, ..] if matches!(*leaf, "root" | "cwd" | "exe") => 0,
        _ => return false,
    };
    magic_at + 1 < tail.len() || follow_final
}

/// Turn a user-supplied path (absolute or relative to `task`'s cwd)
/// into a normalized absolute path. Relative paths are joined onto the
/// task's current working directory; `.`/`..` are collapsed.
pub(crate) fn resolve_cwd_path(task: u64, path: &str) -> alloc::string::String {
    if let Some(host) = path.strip_prefix(HOST_ANCHORED) {
        return normalize_host_path(task, host);
    }
    match normalize_user_walk(task, &cwd_joined(task, path)) {
        // Re-root under the task's chroot (if any) so a chrooted process —
        // e.g. a container — resolves paths against the chrooted rootfs, not
        // the host root. No-op for tasks without a chroot.
        WalkedPath::User(normalized) => apply_chroot(&normalized),
        WalkedPath::Host(host) => host,
    }
}

// ── Pinned walk (Refs #3177, L3) ────────────────────────────────────
//
// `resolve_cwd_path` above joins strings onto the cwd string and
// collapses `..` lexically, so a rename under a live cwd silently
// re-targets every later relative lookup and `..` out of a bind mount
// answers from the spelling, not the tree. The pinned walk replaces it
// as the funnel every syscall path uses: resolution starts at the
// process pins ([`FsPath`]), walks components from the start dentry
// ([`narf_filesystem::resolve_pinned_async`]), and renders the host path
// from the walked dentry — which follows renames — instead of from the
// spelling it was given.
//
// The walk reports partial progress, so a path that does not exist yet
// (open(O_CREAT), mkdir) still renders its full spelling from the
// longest resolved prefix plus the remaining components, and the
// downstream re-resolution produces the errno, exactly as the string
// funnel did. The downstream VFS calls still take host strings and
// re-resolve them (a remaining TOCTOU window a follow-up lane closes by
// threading the dentry through); what L3 settles is the START of the
// walk and every `..` / mount / symlink decision inside it.
//
// Known limits, for L4/L5 (see the PR body): a pin whose mount was
// unmounted (lazy-detached) falls back to the string funnel — the pin
// carries no mount root/path to render from — and the fd's recorded
// dentry is not available yet, so proc-fd jumps resolve the fd's path
// string through the pinned walk from the global root (L5 records the
// dentry at open time and makes it exact).

/// What the pinned walk resolved a user path to.
pub(crate) struct PinnedResolved {
    /// Host-absolute rendering of the resolved (or longest-resolved)
    /// path.
    pub host_path: alloc::string::String,
    /// Mount the rendered path is on.
    pub mount_id: u64,
    /// The mount link the reached directory is on (path + root for
    /// rendering the link itself again, e.g. a magic-link jump).
    pub mount: narf_filesystem::MountLink,
    /// Directory dentry reached: the target itself for a directory, the
    /// parent for a leaf / magic / exe link.
    pub dir: alloc::sync::Arc<narf_filesystem::Dentry>,
    /// Classification of the final component when the walk finished it.
    pub target: Option<narf_filesystem::PinnedTarget>,
    /// Components the walk did not consume (empty when fully resolved).
    pub remaining: alloc::vec::Vec<alloc::string::String>,
    /// The failure that stopped the walk, if any.
    pub error: Option<narf_filesystem::FsError>,
    /// True when the whole path resolved to a directory or a leaf.
    pub fully_resolved: bool,
}

impl PinnedResolved {
    /// The target directory dentry when the walk fully resolved to one
    /// — the dentry a `chdir` / `chroot` installs as the new pin.
    pub(crate) fn target_dentry(&self) -> Option<alloc::sync::Arc<narf_filesystem::Dentry>> {
        match self.target {
            Some(narf_filesystem::PinnedTarget::Directory) => Some(self.dir.clone()),
            _ => None,
        }
    }
}

/// Render a pinned-walk outcome back to a host-absolute path: the
/// mount's path anchors the `d_path` render inside the mount, the final
/// component's name (for a leaf / magic / exe link) and any remaining
/// spelling append after it. `None` when the reached dentry is not
/// under its mount's root — the caller falls back to the string funnel.
fn render_pinned(walk: &narf_filesystem::PinnedWalk) -> Option<alloc::string::String> {
    let mut host = render_dentry_dir(&walk.dir, &walk.mount)?;
    match &walk.target {
        Some(narf_filesystem::PinnedTarget::Leaf { name, .. })
        | Some(narf_filesystem::PinnedTarget::MagicLink { name })
        | Some(narf_filesystem::PinnedTarget::ExeLink { name }) => {
            push_host_component(&mut host, name);
        }
        Some(narf_filesystem::PinnedTarget::Directory) | None => {}
    }
    for comp in &walk.remaining {
        push_host_component(&mut host, comp);
    }
    Some(host)
}

/// Append one component to a rendered host path. The root renders as
/// `"/"`, so a plain `push('/')` spelled a name under it `//name` — and
/// the string resolvers downstream match mounts by prefix, so `//p/x`
/// missed the mount at `/p` and every create, unlink and rename under a
/// mount with no mountpoint directory in `/` failed ENOENT.
fn push_host_component(host: &mut alloc::string::String, component: &str) {
    if !host.ends_with('/') {
        host.push('/');
    }
    host.push_str(component);
}

/// Render a directory dentry to its host-absolute path: the mount's
/// path anchors the `d_path` render inside the mount. `None` when the
/// dentry is not under its mount's root.
fn render_dentry_dir(
    dir: &narf_filesystem::Dentry,
    mount: &narf_filesystem::MountLink,
) -> Option<alloc::string::String> {
    let rel = narf_filesystem::Dentry::d_path(dir, &mount.root)?;
    Some(if mount.path == "/" {
        rel
    } else if rel == "/" {
        mount.path.clone()
    } else {
        alloc::format!("{}{}", mount.path.trim_end_matches('/'), rel)
    })
}

/// `rel` such that `path` is `root` + `/` + `rel`, with `path` and `root`
/// BOTH host-absolute: the component-wise form of [`path_is_within`].
fn host_path_below<'a>(path: &'a str, root: &str) -> Option<&'a str> {
    if !path_is_within(path, root) {
        return None;
    }
    let rest = if root == "/" || root.is_empty() {
        path
    } else {
        &path[root.trim_end_matches('/').len()..]
    };
    Some(rest.trim_start_matches('/'))
}

/// The filesystem walker's scope flags for an in-flight `openat2`, if
/// any. `stop_at_exe` is the stat retry's mode, not a scope flag.
fn pinned_scope_from(
    scope: &Option<ResolveScope>,
    stop_at_exe: bool,
) -> narf_filesystem::PinnedScope {
    let Some(sc) = scope else {
        return narf_filesystem::PinnedScope {
            stop_at_exe,
            ..Default::default()
        };
    };
    narf_filesystem::PinnedScope {
        no_symlinks: sc.no_symlinks,
        no_xdev: sc.no_xdev,
        xdev_mount: sc.xdev_mount,
        no_magiclinks: sc.no_magiclinks,
        no_jumps: sc.no_xdev || sc.is_scoped(),
        // Set by the scoped walk that starts at the scope root; the other
        // walks are not bounded by it.
        beneath: false,
        stop_at_exe,
    }
}

/// Run the pinned walk from `start` (clamped at `root`) over the
/// relative `rel`, and render the outcome. `None` when the pins name a
/// mount that is no longer in the caller's table (lazy-detached) or
/// when the render fails — the caller falls back to the string funnel.
fn run_pinned_walk(
    start: FsPath,
    root: FsPath,
    rel: &str,
    follow_final: bool,
    scope: narf_filesystem::PinnedScope,
    mut search: Option<&mut narf_filesystem::PinnedSearch>,
) -> Option<PinnedResolved> {
    let (start_link, root_link) = match current_mount_namespace() {
        Some(ns) => (
            ns.mount_by_id(start.mount_id)?,
            ns.mount_by_id(root.mount_id)?,
        ),
        None => {
            let reg = narf_filesystem::registry();
            (
                reg.mount_by_id(start.mount_id)?,
                reg.mount_by_id(root.mount_id)?,
            )
        }
    };
    let start_pin = narf_filesystem::PinnedStart {
        dentry: start.dentry,
        mount: start_link,
    };
    let root_pin = narf_filesystem::PinnedStart {
        dentry: root.dentry,
        mount: root_link,
    };
    let walk = match current_mount_namespace() {
        Some(ns) => poll_blocking(narf_filesystem::resolve_pinned_async(
            start_pin,
            root_pin,
            rel,
            follow_final,
            scope,
            &*ns,
            search.as_deref_mut(),
        )),
        None => poll_blocking(narf_filesystem::resolve_pinned_async(
            start_pin,
            root_pin,
            rel,
            follow_final,
            scope,
            narf_filesystem::registry(),
            search.as_deref_mut(),
        )),
    }
    .and_then(Result::ok)?;
    let host_path = render_pinned(&walk)?;
    if let Some(search) = search.filter(|search| search.arrived() && walk.remaining.is_empty()) {
        search.end_skip(walked_to(&walk, &host_path));
    }
    let fully_resolved = walk.remaining.is_empty()
        && matches!(
            walk.target,
            Some(narf_filesystem::PinnedTarget::Directory)
                | Some(narf_filesystem::PinnedTarget::Leaf { .. })
        );
    Some(PinnedResolved {
        host_path,
        mount_id: walk.mount.id,
        mount: walk.mount,
        dir: walk.dir,
        target: walk.target,
        remaining: walk.remaining,
        error: walk.error,
        fully_resolved,
    })
}

/// The directory or file a finished walk to `host_path` stands on.
fn walked_to(
    walk: &narf_filesystem::PinnedWalk,
    host_path: &str,
) -> Option<narf_filesystem::HeldInode> {
    use narf_filesystem::{HeldInode, PinnedTarget};
    match &walk.target {
        Some(PinnedTarget::Directory) => walk.dir.directory().map(HeldInode::Dir),
        // By path: a file may be mounted on the name.
        Some(PinnedTarget::Leaf { .. }) => {
            resolve_file_absolute_ext(host_path, false).map(HeldInode::of_file)
        }
        _ => None,
    }
}

/// Walk a host-absolute path: the entry point for paths that are already
/// in host coordinates (fd paths, the symlink expander's input, a
/// magic-link jump target).
///
/// The walk is BOUNDED by the task's root pin, which is Linux's
/// `nd->root`: an absolute symlink target restarts there (`nd_jump_root`)
/// and `..` stops there (`follow_dotdot`). Bounding it at the global root
/// let a link a chrooted task follows — `/link -> /etc/shadow`, or
/// `../file` at the process root — resolve against the host root,
/// outside the chroot.
///
/// A path under the task's root STARTS at that root, spelled as the task
/// sees it: Linux walks an absolute name from `nd->root` (`path_init`),
/// never down from the global root through the chroot's own mountpoint.
///
/// A path outside the root — a descriptor opened before the chroot — starts at
/// the root of the mount namespace, above which its `..` does not lead. Only
/// one that is not below that either, in a root that a `pivot_root` left
/// behind, starts at the global root.
///
/// `search` collects the directories searched; where it starts at something
/// held, the way there was counted along `host_path`.
fn resolve_host_pinned(
    task: u64,
    host_path: &str,
    follow_final: bool,
    scope: narf_filesystem::PinnedScope,
    mut search: Option<&mut narf_filesystem::PinnedSearch>,
) -> Option<PinnedResolved> {
    let root = root_pin(task);
    if let Some(root) = &root {
        // The root pin and the root string are written together
        // (`set_fs_root`), so the string strip names a path under the pin.
        if root_dir_prefix(task).is_some() {
            if let Some(visible) = visible_path_of(task, host_path) {
                let rel = visible.trim_start_matches('/');
                exempt_below(search.as_deref_mut(), host_path, rel);
                return run_pinned_walk(
                    root.clone(),
                    root.clone(),
                    rel,
                    follow_final,
                    scope,
                    search,
                );
            }
        }
    }
    let initial = initial_fs_path(task)?;
    let bound = root.unwrap_or_else(|| initial.clone());
    let top = namespace_root_of(task);
    // At `/` it is where the walk starts anyway, and no walk names its start.
    let below = host_path_below(host_path, &top)
        .filter(|rel| top != "/" && !rel.is_empty())
        .and_then(|rel| Some((namespace_root_path(task)?, rel)));
    let (start, rel) = below.unwrap_or_else(|| (initial, host_path.trim_start_matches('/')));
    exempt_below(search.as_deref_mut(), host_path, rel);
    run_pinned_walk(start, bound, rel, follow_final, scope, search)
}

fn path_components(path: &str) -> usize {
    path.split('/').filter(|comp| !comp.is_empty()).count()
}

/// `search` was counted along `path`, and the walk goes along `rel`, the end
/// of it: what comes before is not walked.
fn exempt_below(search: Option<&mut narf_filesystem::PinnedSearch>, path: &str, rel: &str) {
    if let Some(search) = search {
        search.walk_starts_below(path_components(path).saturating_sub(path_components(rel)));
    }
}

/// A `/proc/<pid>` link that leads to a file which is open (`nd_jump_link`),
/// and not to what has the name that the link reads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum OpenLink {
    /// `fd/N`: a descriptor of the task.
    Fd(u32),
    /// `exe`: the program it runs (`mm->exe_file`).
    Exe,
}

/// What the link `name` in the directory `dir` stands for, if that is the `fd`
/// directory of a task, or its own one: `(owning task, link)`. By the directory
/// and not by its path, as a procfs may be mounted anywhere.
fn proc_open_link_in(dir: &narf_filesystem::Dentry, name: &str) -> Option<(u64, OpenLink)> {
    use narf_filesystem::procfs::pid_ext;
    let dir = dir.directory()?;
    let fds = dir
        .as_any()
        .and_then(|dir| dir.downcast_ref::<pid_ext::ProcFdDir>());
    let (tid, link) = match fds {
        Some(fds) => (fds.thread(), OpenLink::Fd(name.parse().ok()?)),
        None => (pid_ext::exe_link_thread(&*dir, name)?, OpenLink::Exe),
    };
    Some((proc_pid_to_tid(tid), link))
}

/// The jump half of a proc-fd magic link the pinned walk stopped at:
/// resolve the fd's path string through the pinned walk from the global
/// root (L5 records the dentry at open time and makes this exact), with
/// the components after the link appended. `None` when the fd has no
/// name to walk to — a pipe, socket or anonymous descriptor — or the
/// link cannot be spelled in the caller's view, in which case the caller
/// falls back to the rendered link path itself.
///
/// The way may lead through further links of that kind, which are followed as
/// well, up to [`SYMLOOP_MAX`] of them: then the walk ends with `SymlinkLoop`.
///
/// `creds` are the ids the walk goes by, which may not be enough to follow the
/// link of another process.
fn jump_magic_link(
    task: u64,
    resolved: &PinnedResolved,
    follow_final: bool,
    scope: narf_filesystem::PinnedScope,
    mut search: Option<&mut narf_filesystem::PinnedSearch>,
    creds: PtraceCreds,
) -> Option<PinnedResolved> {
    let mut jump = magic_link_jump(task, resolved, follow_final, search.as_deref_mut(), creds)?;
    let mut jumps = 1;
    // Not by recursion: who calls decides how many there are.
    loop {
        let (path, follow) = jump;
        let mut next = resolve_host_pinned(task, &path, follow, scope, search.as_deref_mut())?;
        let Some(further) = magic_link_jump(task, &next, follow, search.as_deref_mut(), creds)
        else {
            return Some(next);
        };
        if jumps == SYMLOOP_MAX {
            next.target = None;
            next.error = Some(narf_filesystem::FsError::SymlinkLoop);
            return Some(next);
        }
        jump = further;
        jumps += 1;
    }
}

/// Where the magic link that `resolved` ended at leads, with what comes after
/// it, in host coordinates, and whether the last component of that is to be
/// followed. `None` if it ended at none, or at one of a file without a path.
fn magic_link_jump(
    task: u64,
    resolved: &PinnedResolved,
    follow_final: bool,
    search: Option<&mut narf_filesystem::PinnedSearch>,
    creds: PtraceCreds,
) -> Option<(alloc::string::String, bool)> {
    let Some(narf_filesystem::PinnedTarget::MagicLink { name }) = &resolved.target else {
        return None;
    };
    let (owner, link) = proc_open_link_in(&resolved.dir, name)?;
    // `proc_pid_get_link`: `proc_fd_access_allowed`.
    if !may_follow_proc_fd(task, owner, creds) {
        if let Some(search) = search {
            search.refused = true;
        }
        return None;
    }
    let Some(ProcFdLanding::Path(mut path)) = open_file_landing(owner, link) else {
        return None;
    };
    // Linux lands on the file; only what follows the link is walked.
    if let Some(search) = search {
        search.landed = resolved.remaining.is_empty();
        if let Some(held) = linked_inode(owner, link) {
            search.start_at(path_components(&path), held);
        }
    }
    for comp in &resolved.remaining {
        push_host_component(&mut path, comp);
    }
    // `nd_jump_link` lands on the file, which may be a symlink opened with
    // `O_PATH | O_NOFOLLOW`.
    Some((path, follow_final && !resolved.remaining.is_empty()))
}

/// [`resolve_host_pinned`], and on through the magic links on the way.
fn resolve_host_through_links(
    task: u64,
    host_path: &str,
    follow_final: bool,
    scope: narf_filesystem::PinnedScope,
    mut search: Option<&mut narf_filesystem::PinnedSearch>,
    creds: PtraceCreds,
) -> Option<PinnedResolved> {
    let resolved =
        resolve_host_pinned(task, host_path, follow_final, scope, search.as_deref_mut())?;
    jump_magic_link(task, &resolved, follow_final, scope, search, creds).or(Some(resolved))
}

/// Resolve a user-view path through the pinned walk: relative paths
/// start at the pwd pin, absolute paths at the root pin (or the initial
/// root mount when `root` is `None`). Under `RESOLVE_IN_ROOT` the scope
/// root pin is the root for this call. `None` when no pins are installed
/// yet (boot/harness before `cwd_init`) or the walk cannot render — the
/// caller falls back to the string funnel.
pub(crate) fn resolve_from_pin_dentry(
    task: u64,
    path: &str,
    follow_final: bool,
) -> Option<PinnedResolved> {
    resolve_from_pin_through_links(task, path, follow_final, None, PtraceCreds::Fs)
}

fn resolve_from_pin_through_links(
    task: u64,
    path: &str,
    follow_final: bool,
    mut search: Option<&mut narf_filesystem::PinnedSearch>,
    creds: PtraceCreds,
) -> Option<PinnedResolved> {
    let scope = current_resolve_scope();
    let walker_scope = pinned_scope_from(&scope, false);
    let root_pin = root_pin(task).or_else(|| initial_fs_path(task))?;
    let start_pin = if path.starts_with('/') {
        if scope.as_ref().is_some_and(|s| s.in_root) {
            scope
                .as_ref()
                .and_then(|s| s.root_pin.clone())
                .unwrap_or_else(|| root_pin.clone())
        } else {
            root_pin.clone()
        }
    } else if scope.as_ref().is_some_and(|s| s.in_root) {
        // A relative walk under `RESOLVE_IN_ROOT` starts at the dirfd,
        // which is the scope root — not at the cwd.
        scope
            .as_ref()
            .and_then(|s| s.root_pin.clone())
            .unwrap_or_else(|| root_pin.clone())
    } else {
        pwd_pin(task).or_else(|| initial_fs_path(task))?
    };
    // Under `RESOLVE_IN_ROOT` the scope root is the walk's bound as well
    // as its start: `..` is a no-op there, not a climb toward the task
    // root. Otherwise the bound is the task root pin, as before.
    let bound_pin = if scope.as_ref().is_some_and(|s| s.in_root) {
        scope
            .as_ref()
            .and_then(|s| s.root_pin.clone())
            .unwrap_or_else(|| root_pin.clone())
    } else {
        root_pin.clone()
    };
    // `sys_openat` already joined a relative openat2 path onto the
    // dirfd, so an absolute input may carry the scope root's prefix
    // (`/p4/../p4/f`): strip it, so the walk starts at the scope root
    // dentry instead of looking for the dirfd's name below it. The input
    // is in the caller's view ([`resolve_at_path`]) and the scope root is
    // recorded in host coordinates, so compare it as the caller sees it.
    // A path outside the root is walked as relative to the root — the same
    // rule the old string prefixing applied.
    let rel = if scope.as_ref().is_some_and(|s| s.in_root) {
        let root_str = scope
            .as_ref()
            .map(|s| visible_path_of(task, &s.root).unwrap_or(&s.root))
            .unwrap_or("/");
        if root_str != "/" {
            match path.strip_prefix(root_str) {
                Some(rest) => rest.trim_start_matches('/'),
                None => path.trim_start_matches('/'),
            }
        } else {
            path.trim_start_matches('/')
        }
    } else {
        path.trim_start_matches('/')
    };
    exempt_below(search.as_deref_mut(), path, rel);
    let resolved = run_pinned_walk(
        start_pin,
        bound_pin,
        rel,
        follow_final,
        walker_scope,
        search.as_deref_mut(),
    )?;
    jump_magic_link(task, &resolved, follow_final, walker_scope, search, creds).or(Some(resolved))
}

/// The pinned funnel: every syscall path resolution goes through here
/// instead of [`resolve_cwd_path`]. Same shape — a host-absolute string
/// — so the downstream VFS calls are unchanged; what changes is where
/// the walk starts (the pin, not the cwd string) and how `..`, mounts
/// and symlinks are decided (by dentry, not by spelling).
///
/// The final component is never followed, as the string funnel never
/// followed it: the syscall decides, the way Linux passes
/// `LOOKUP_FOLLOW` per call (`readlinkat` and `unlinkat` never set it,
/// `fstatat` drops it for `AT_SYMLINK_NOFOLLOW`, `openat` for
/// `O_NOFOLLOW`). The callers expand a final link themselves when they
/// should (`resolve_vfs_symlink_path(path, follow)`,
/// `stat_ino_path_dir_aware_ext(path, follow)`); following here made
/// `readlink` see the target, `lstat` stat it, and `unlink` / `rename`
/// act on it instead of on the link.
pub(crate) fn resolve_from_pin(task: u64, path: &str) -> alloc::string::String {
    if let Some(host) = path.strip_prefix(HOST_ANCHORED) {
        return normalize_host_path(task, host);
    }
    match resolve_from_pin_dentry(task, path, false) {
        Some(resolved) => resolved.host_path,
        // No pins yet (boot/harness before `cwd_init`, or a detached
        // mount): the string funnel is the only answer.
        None => resolve_cwd_path(task, path),
    }
}

/// Where a walk starts when that is an object the caller holds (`dirfd`, or
/// the file a magic link jumps to) and the path only spells the way to it.
/// The default is a walk from the root or the working directory.
#[derive(Clone, Default)]
pub(crate) struct WalkStart {
    /// The length of the part of the path that spells the way.
    len: usize,
    held: Option<narf_filesystem::HeldInode>,
}

impl WalkStart {
    /// `path` as a whole spells the way to `held`.
    fn at(path: &str, held: Option<narf_filesystem::HeldInode>) -> Self {
        Self {
            len: path.len(),
            held,
        }
    }

    /// `LOOKUP_EMPTY`: the working directory itself, for the path `.`, which
    /// would be searched for a dot that somebody wrote.
    fn cwd(task: u64) -> Self {
        let dir = pwd_pin(task).and_then(|pwd| pwd.dentry.directory());
        Self::at(".", dir.map(narf_filesystem::HeldInode::Dir))
    }
}

/// The inode descriptor `n` of `owner` is open on.
fn fd_inode(owner: u64, n: u32) -> Option<narf_filesystem::HeldInode> {
    let ops = fd::with_table(owner, |table| Some(table.get(n)?.ops.clone())).flatten()?;
    Some(narf_filesystem::HeldInode::of_file(ops))
}

/// The inode of the file that `link` of `owner` leads to.
fn linked_inode(owner: u64, link: OpenLink) -> Option<narf_filesystem::HeldInode> {
    match link {
        OpenLink::Fd(n) => fd_inode(owner, n),
        OpenLink::Exe => Some(narf_filesystem::HeldInode::of_file(
            executable_of(owner)?.ops,
        )),
    }
}

/// The open file that `link` of `owner` leads to.
fn linked_file(
    owner: u64,
    link: OpenLink,
) -> Option<(
    alloc::sync::Arc<dyn narf_filesystem::FileOps>,
    crate::fd::Description,
)> {
    match link {
        OpenLink::Fd(n) => fd::with_table(owner, |table| {
            Some((table.get(n)?.ops.clone(), table.description(n)?))
        })
        .flatten(),
        OpenLink::Exe => {
            let exe = executable_of(owner)?;
            Some((exe.ops, exe.opened?))
        }
    }
}

/// The directory `/proc/<tid>/{root,cwd}` jumps to, by outer tid, or the file
/// `exe` does.
fn proc_link_inode(
    tid: u64,
    field: narf_filesystem::procfs::pid_ext::PidExtField,
) -> Option<narf_filesystem::HeldInode> {
    use narf_filesystem::procfs::pid_ext::PidExtField;
    let task = proc_pid_to_tid(tid);
    let dir = match field {
        PidExtField::Root => root_pin(task).or_else(|| initial_fs_path(task))?,
        PidExtField::Cwd => pwd_pin(task)?,
        PidExtField::Exe => {
            let exe = executable_of(task)?;
            return Some(narf_filesystem::HeldInode::of_file(exe.ops));
        }
        _ => return None,
    };
    if has_left_fs(task) {
        return None;
    }
    dir.dentry.directory().map(narf_filesystem::HeldInode::Dir)
}

/// An empty record for a walk, which starts after the first `components` when
/// they do lead to `held`.
fn new_search(
    components: usize,
    held: Option<narf_filesystem::HeldInode>,
) -> narf_filesystem::PinnedSearch {
    let mut search = narf_filesystem::PinnedSearch::new(proc_link_inode);
    if let Some(held) = held {
        search.start_at(components, held);
    }
    search
}

/// What [`walk_from_pin_searchable`] finds.
type SearchedWalk = (
    alloc::string::String,
    narf_filesystem::PinnedSearch,
    Option<PinnedResolved>,
);

/// [`resolve_from_pin`] with `link_path_walk`'s `may_lookup` on every
/// directory of the walk, links it goes through included: `-EACCES` when
/// `creds` may not search one. [`walk_path`] is what the syscalls call.
///
/// Linux does not walk to where `start` is, so nothing above that is checked.
///
/// Also returns the record for a second walk along the resolved path, which
/// starts where this one ended, and how the walk ended. That is `None` when
/// there is no dentry to start from, and the path was put together by name.
fn walk_from_pin_searchable(
    task: u64,
    path: &str,
    start: WalkStart,
    creds: PtraceCreds,
) -> Result<SearchedWalk, i64> {
    let base = path.get(..start.len).unwrap_or("");
    if let Some(host) = path.strip_prefix(HOST_ANCHORED) {
        let base = base.trim_start_matches(HOST_ANCHORED);
        let mut search = new_search(path_components(base), start.held.clone());
        let scope = Default::default();
        let search_ref = Some(&mut search);
        // A scope is for the second walk to enforce, which has to meet the links.
        let scoped = current_resolve_scope().is_some();
        let resolved = if scoped {
            resolve_host_pinned(task, host, false, scope, search_ref)
        } else {
            resolve_host_through_links(task, host, false, scope, search_ref, creds)
        };
        let Some(resolved) = resolved else {
            return search_by_name(task, path, start, false, creds);
        };
        may_search_all(task, &mut search, creds)?;
        if scoped {
            let next = new_search(path_components(base), start.held);
            let way = if path_has_dotdot(host) {
                alloc::string::String::from(host)
            } else {
                normalize_abs(host)
            };
            return Ok((way, next, Some(resolved)));
        }
        let next = search_after(&resolved);
        return Ok((resolved.host_path.clone(), next, Some(resolved)));
    }
    let mut search = new_search(path_components(base), start.held.clone());
    let resolved = resolve_from_pin_through_links(task, path, false, Some(&mut search), creds);
    if let Some(resolved) = resolved {
        may_search_all(task, &mut search, creds)?;
        let next = search_after(&resolved);
        return Ok((resolved.host_path.clone(), next, Some(resolved)));
    }
    search_by_name(task, path, start, false, creds)
}

fn path_has_dotdot(path: &str) -> bool {
    path.split('/').any(|comp| comp == "..")
}

/// The record for a walk along the path `resolved` was rendered to: its
/// directory was reached and checked.
fn search_after(resolved: &PinnedResolved) -> narf_filesystem::PinnedSearch {
    let leaf = !matches!(
        resolved.target,
        None | Some(narf_filesystem::PinnedTarget::Directory)
    );
    let below = resolved.remaining.len() + usize::from(leaf);
    new_search(
        path_components(&resolved.host_path).saturating_sub(below),
        resolved
            .dir
            .directory()
            .map(narf_filesystem::HeldInode::Dir),
    )
}

/// The rest of [`walk_from_pin_searchable`] when the way to where the walk
/// ended cannot be told from its dentries: the dcache let go of a directory above
/// the working directory, or the mount that the walk starts on was unmounted.
///
/// `path` is walked from the root then, by the name that the working directory
/// has. Linux would start in that directory, so nothing above it is checked, if
/// that is where the name leads.
fn search_by_name(
    task: u64,
    path: &str,
    start: WalkStart,
    follow_final: bool,
    creds: PtraceCreds,
) -> Result<SearchedWalk, i64> {
    let base = path.get(..start.len).unwrap_or("");
    // `..` is left for the walk: it searches the directory that it leads out of.
    let (spelled, components, held) = if let Some(host) = path.strip_prefix(HOST_ANCHORED) {
        let base = base.trim_start_matches(HOST_ANCHORED);
        (
            alloc::string::String::from(host),
            path_components(base),
            start.held,
        )
    } else if path.starts_with('/') {
        (
            apply_chroot(path),
            path_components(&apply_chroot(base)),
            start.held,
        )
    } else {
        let cwd = apply_chroot(&cwd_of(task));
        let held = start.held.or_else(|| {
            let pwd = pwd_pin(task)?.dentry.directory()?;
            Some(narf_filesystem::HeldInode::Dir(pwd))
        });
        let components = path_components(&cwd) + path_components(base);
        (
            alloc::format!("{}/{path}", cwd.trim_end_matches('/')),
            components,
            held,
        )
    };
    // A root that is known by its name alone does not stop the walk of a `..`.
    let is_bound = root_pin(task).is_some() || root_dir_prefix(task).is_none_or(|root| root == "/");
    let spelled = if is_bound || !path_has_dotdot(&spelled) {
        spelled
    } else {
        resolve_cwd_path(task, path)
    };
    let scope = pinned_scope_from(&current_resolve_scope(), false);
    let mut search = new_search(components, held);
    let walked = resolve_host_through_links(
        task,
        &spelled,
        follow_final,
        scope,
        Some(&mut search),
        creds,
    );
    if let Some(walked) = walked {
        may_search_all(task, &mut search, creds)?;
        let next = search_after(&walked);
        return Ok((walked.host_path.clone(), next, Some(walked)));
    }
    let host = resolve_cwd_path(task, path);
    let above_root = path_components(&resolve_cwd_path(task, "/"));
    path_searchable_below(&host, above_root, task, creds).map_err(|error| -copy_fs_errno(error))?;
    Ok((host, new_search(0, None), None))
}

/// `may_lookup` on each directory a walk searched, and `may_follow_link` on the
/// last links that it followed.
fn may_search_all(
    task: u64,
    search: &mut narf_filesystem::PinnedSearch,
    creds: PtraceCreds,
) -> Result<(), i64> {
    // A walk that stopped on the way to where it was to start.
    search.end_skip(None);
    for dentry in &search.dirs {
        // A mountpoint that exists in the mount table alone has no inode.
        if let Some(dir) = dentry.directory() {
            dir_permitted(&*dir, task, MAY_SEARCH, creds).map_err(|error| -copy_fs_errno(error))?;
        }
    }
    // `may_follow_link`: links that only their owner may follow.
    let is_callers = |owner: &u32| {
        let ids = read_uidgid(task);
        let caller = match creds {
            PtraceCreds::Access => ids.uid,
            PtraceCreds::Fs | PtraceCreds::Real => ids.fsuid,
        };
        *owner == caller
    };
    if search.refused || !search.links.iter().all(is_callers) {
        return Err(-EACCES);
    }
    Ok(())
}

/// The walk of `chdir` and `chroot`: [`resolve_from_pin_dentry`], with every
/// directory on the way searched.
pub(crate) fn resolve_dir_from_pin_searchable(
    task: u64,
    path: &str,
) -> Result<Option<PinnedResolved>, i64> {
    let creds = PtraceCreds::Fs;
    let mut search = new_search(0, None);
    let resolved = resolve_from_pin_through_links(task, path, true, Some(&mut search), creds);
    may_search_all(task, &mut search, creds)?;
    if resolved.is_some() {
        return Ok(resolved);
    }
    let (_, _, walked) = search_by_name(task, path, WalkStart::default(), true, creds)?;
    Ok(walked)
}

/// The user-view half of [`resolve_from_pin`]: the resolved path as the
/// caller sees it, final component unfollowed (see there). A caller
/// that needs the followed directory — the cwd mirror `sys_chdir` keeps
/// for `getcwd` — renders it from its own following walk with
/// [`user_view_of_host`].
pub(crate) fn resolve_from_pin_user(task: u64, path: &str) -> alloc::string::String {
    match resolve_from_pin_dentry(task, path, false) {
        Some(resolved) => user_view_of_host(task, resolved.host_path),
        None => resolve_cwd_path_user(task, path),
    }
}

/// A host-absolute path as `task` sees it: re-rooted under its chroot,
/// or the host spelling when the path lies outside that root.
pub(crate) fn user_view_of_host(task: u64, host: alloc::string::String) -> alloc::string::String {
    visible_path_of(task, &host)
        .map(alloc::string::String::from)
        .unwrap_or(host)
}

/// The number of symlink expansions (`SYMLOOP_MAX`) a single
/// `resolve_vfs_symlink_path` call will perform before giving up with
/// `ELOOP`. Matches Linux (the 2.6-era de-facto ceiling) and the
/// filesystem-local resolver's own `SYMLOOP_MAX` in `resolve_async_ext`.
const SYMLOOP_MAX: usize = 40;

/// True when every component of `path` is served by a SINGLE covering mount,
/// so a per-component walk against that mount's canonical root faithfully
/// reproduces VFS resolution. Returns `false` (→ take the slow per-prefix
/// path) when a proper prefix of `path` enters a deeper mount, or when
/// `path` is an ancestor of a mount point (a component that has no real
/// node in the covering filesystem, only a synthetic dir). Both cases mean
/// a component "crosses a mount", which the single-fs fast walk cannot see.
fn current_single_mount_root(
    path: &str,
) -> Option<(alloc::sync::Arc<narf_filesystem::Dentry>, &str, u64)> {
    let (root, rel_start, mount_id) = if let Some(namespace) = current_mount_namespace() {
        namespace.resolve_absolute_single_mount_with_root(path, |_fs, root, rel, mount_id| {
            (root, path.len() - rel.len(), mount_id)
        })?
    } else {
        narf_filesystem::registry()
            .resolve_absolute_single_mount_with_root(path, |_fs, root, rel, mount_id| {
                (root, path.len() - rel.len(), mount_id)
            })?
    };
    Some((root, &path[rel_start..], mount_id))
}
// ── openat2 resolution scope ────────────────────────────────────
//
// Linux carries these on `current->nameidata`, which is why
// `nd_jump_link` can consult them from deep inside a magic-link jump
// without every frame between passing them down. NARF keeps the same
// shape: the scope is per-task, installed for exactly the duration of one
// `openat2` and read by the resolver, so no existing caller's signature
// changes and no other syscall can accidentally inherit it.

/// The `RESOLVE_*` constraints of an in-flight `openat2`.
#[derive(Clone, Default, Debug)]
pub(crate) struct ResolveScope {
    /// `RESOLVE_NO_SYMLINKS` — any symlink encountered is -ELOOP. Also set
    /// for a mount carrying `MOUNT_ATTR_NOSYMFOLLOW`, which `fs/namei.c`
    /// funnels into the same check.
    pub no_symlinks: bool,
    /// `RESOLVE_NO_MAGICLINKS` — a procfs-style link is -ELOOP.
    pub no_magiclinks: bool,
    /// `RESOLVE_NO_XDEV` — leaving the starting mount is -EXDEV.
    pub no_xdev: bool,
    /// `RESOLVE_BENEATH` — the result must stay under [`Self::root`].
    pub beneath: bool,
    /// `RESOLVE_IN_ROOT` — [`Self::root`] acts as "/" for this call.
    pub in_root: bool,
    /// The dirfd's absolute path, for `beneath` / `in_root`.
    pub root: alloc::string::String,
    /// The dirfd's pinned directory (the dirfd's recorded dentry, or
    /// the pwd pin for `AT_FDCWD`), for the dentry-based `beneath` /
    /// `in_root` checks. `None` when the dirfd's path does not resolve
    /// to a dentry — a detached mount, until L5 records the dentry at
    /// open time — in which case the string [`Self::root`] checks apply
    /// instead. Refs #3177.
    pub root_pin: Option<FsPath>,
    /// The mount `no_xdev` is measured from: the dirfd's (or the working
    /// directory's), where `path_init` starts a relative walk. `None` for an
    /// absolute walk, which starts at the root (`nd_jump_root`), the walk's
    /// own start mount.
    pub xdev_mount: Option<u64>,
}

impl ResolveScope {
    /// Whether a walk under it differs from any other.
    pub(crate) fn restricts(&self) -> bool {
        self.no_symlinks || self.no_magiclinks || self.no_xdev || self.is_scoped()
    }

    fn is_scoped(&self) -> bool {
        self.beneath || self.in_root
    }
}

static RESOLVE_SCOPE: narf_lib::sync::IrqSafeSpinLock<
    Option<alloc::collections::BTreeMap<u64, ResolveScope>>,
> = narf_lib::sync::IrqSafeSpinLock::new(None);

/// Whether ANY task currently has a scope installed.
///
/// Read on every path resolution, so it must not take the table lock in
/// the overwhelmingly common case of nobody being inside an `openat2`.
static RESOLVE_SCOPE_ACTIVE: AtomicUsize = AtomicUsize::new(0);

/// Run `body` with `scope` installed for `task`.
///
/// Restores rather than clears: `openat2` is not reentrant today, but a
/// future magic-link jump that re-enters the open path must not drop an
/// outer scope on the way back out.
pub(crate) fn with_resolve_scope<R>(task: u64, scope: ResolveScope, body: impl FnOnce() -> R) -> R {
    let prev = {
        let mut g = RESOLVE_SCOPE.lock();
        let m = g.get_or_insert_with(alloc::collections::BTreeMap::new);
        m.insert(task, scope)
    };
    RESOLVE_SCOPE_ACTIVE.fetch_add(1, Ordering::AcqRel);
    let out = body();
    {
        let mut g = RESOLVE_SCOPE.lock();
        if let Some(m) = g.as_mut() {
            match prev {
                Some(p) => {
                    m.insert(task, p);
                }
                None => {
                    m.remove(&task);
                }
            }
        }
    }
    RESOLVE_SCOPE_ACTIVE.fetch_sub(1, Ordering::AcqRel);
    out
}

/// The calling task's resolution scope, if it is inside an `openat2`.
pub(crate) fn current_resolve_scope() -> Option<ResolveScope> {
    if RESOLVE_SCOPE_ACTIVE.load(Ordering::Acquire) == 0 {
        return None;
    }
    let task = current_task_id();
    RESOLVE_SCOPE
        .lock()
        .as_ref()
        .and_then(|m| m.get(&task).cloned())
}

/// Test hook — drop every installed scope.
#[doc(hidden)]
pub fn __test_resolve_scope_reset() {
    *RESOLVE_SCOPE.lock() = None;
    RESOLVE_SCOPE_ACTIVE.store(0, Ordering::Release);
}

/// `-ELOOP` when this walk may not follow a symlink.
///
/// `fs/namei.c:2036`: `if (nd->flags & LOOKUP_NO_SYMLINKS ||
/// link->mnt->mnt_flags & MNT_NOSYMFOLLOW) return ERR_PTR(-ELOOP);` — the
/// per-call flag and the per-mount attribute are ONE check in Linux, so
/// they are one check here. ELOOP rather than EPERM or EACCES: the caller
/// asked for a path with no symlinks in it, and what it got was a symlink,
/// which is the same shape of answer as running out of link budget.
fn symlink_refused(scope: Option<&ResolveScope>, link_path: &str) -> bool {
    if scope.is_some_and(|s| s.no_symlinks) {
        return true;
    }
    // `MOUNT_ATTR_NOSYMFOLLOW` on the mount the LINK lives on.
    current_mount_flags_at(link_path) & narf_filesystem::mnt_flags::NOSYMFOLLOW != 0
}

/// Fast path for [`resolve_vfs_symlink_path`]: a single O(depth) forward walk
/// that carries the parent-directory handle and looks each component up
/// WITHOUT following symlinks. Returns `Some(path)` only when it has PROVEN
/// the whole path resolves through real directories with no symlink to
/// expand (so the input needs no rewriting); returns `None` to signal the
/// caller to fall back to the slow per-prefix loop — either because a symlink
/// was found (it must be expanded there) or because a lookup could not
/// prove the component is a plain directory.
///
/// This replaces the old O(depth²) behaviour where the caller rebuilt and
/// re-resolved `/c0/…/ci` from the mount root for every component `i`.
fn resolve_vfs_symlink_path_fast(
    expanded: &str,
    follow_final: bool,
    scope: &Option<ResolveScope>,
) -> Option<alloc::string::String> {
    // Clone the covering mount's root `Arc` AND the path RELATIVE to that
    // mount OUT of the mount-table lock before any (block-)I/O: the lookups
    // below drive `poll_blocking`, which busy-spins on the backing device
    // IRQ. Holding the IrqSafeSpinLock across that deadlocks the box (see
    // `resolve_absolute`). `rel` has the mount prefix stripped, so the walk
    // starts at `fs.root()` and steps through the in-mount components only.
    let (root, rel, _) = current_single_mount_root(expanded)?;

    // A complete warmed RCU walk proves that no component requires symlink
    // expansion: cached symlinks deliberately request reference walk. This
    // removes the otherwise-duplicated per-component callback walk from the
    // steady-state open/stat path; a cache miss continues through the existing
    // mount-aware reference walk below and the real resolver warms the cache.
    if narf_filesystem::resolve_cached_dentry(root.clone(), rel).is_some() {
        return Some(alloc::string::String::from(expanded));
    }

    let components: alloc::vec::Vec<&str> = rel
        .split('/')
        .filter(|component| !component.is_empty())
        .collect();
    if components.is_empty() {
        // The path IS the mount root. A file-rooted mount's root could in
        // principle be a symlink (`fs.root_file()`), so defer to the slow
        // path, which inspects the root node exactly as before rather than
        // assuming the mount root is a plain directory.
        return None;
    }

    let mut current_dir = root.directory()?;
    for (index, component) in components.iter().enumerate() {
        let is_final = index + 1 == components.len();
        // Not searchable: nothing to expand, and the caller's own walk says
        // why.
        if !current_dir.admits_caller() {
            return Some(alloc::string::String::from(expanded));
        }

        // NOFOLLOW single-component lookup: `lookup_async` returns the raw
        // node so a symlink is SEEN, not followed. `resolve_async_nofollow`
        // only spares the FINAL component of a multi-component path, so a
        // one-component lookup is exactly the nofollow primitive we need.
        let node = poll_blocking(current_dir.lookup_async(component)).and_then(|r| r.ok());

        let Some(node) = node else {
            // Not a file-shaped node. It may be a dir-only child (e.g.
            // `/dev/pts`): descend if we can. If neither, the component is
            // absent or non-traversable — no symlink to expand here, and
            // any downstream error matches the slow path returning the
            // path unchanged.
            if is_final {
                return Some(alloc::string::String::from(expanded));
            }
            match poll_blocking(current_dir.lookup_dir_async(component)).and_then(|r| r.ok()) {
                Some(next) => {
                    current_dir = next;
                    continue;
                }
                None => return Some(alloc::string::String::from(expanded)),
            }
        };

        let kind = node.stat().mode.file_type;
        if kind == narf_filesystem::FileType::Symlink {
            // A refusal must not be answered by the fast path's
            // "return the path unchanged" fallback, or the caller would
            // open the link's target after being told nothing. Bail to the
            // slow walk, which reports it.
            if (follow_final || !is_final) && symlink_refused(scope.as_ref(), expanded) {
                return None;
            }
            if is_final && !follow_final {
                // NOFOLLOW final symlink: the link itself is the answer;
                // nothing to expand. Mirrors the slow loop's
                // `is_final && !follow_final` skip.
                return Some(alloc::string::String::from(expanded));
            }
            // A symlink that must be expanded (any intermediate symlink, or
            // a final one under FOLLOW). The fast path cannot rewrite the
            // path itself — hand off to the slow per-prefix loop.
            return None;
        }

        if is_final {
            // Final real file/dir, no symlink anywhere on the path.
            return Some(alloc::string::String::from(expanded));
        }

        // Intermediate component: it must be a real directory to keep
        // walking. If it is not (a plain file, or a dir with no `DirOps`
        // shape), stop — there is no symlink here and the path needs no
        // rewrite; downstream open/stat produces the same error the slow
        // path would.
        if kind != narf_filesystem::FileType::Dir {
            return Some(alloc::string::String::from(expanded));
        }
        match poll_blocking(current_dir.lookup_dir_async(component)).and_then(|r| r.ok()) {
            Some(next) => current_dir = next,
            None => return Some(alloc::string::String::from(expanded)),
        }
    }
    Some(alloc::string::String::from(expanded))
}

enum FastCreateResolution {
    Existing {
        node: alloc::sync::Arc<dyn narf_filesystem::FileOps>,
        /// The directory `node` was found in, for the open's
        /// `DirOps::check_open_child`.
        parent: alloc::sync::Arc<dyn narf_filesystem::DirOps>,
        mount_id: u64,
    },
    Missing {
        parent: alloc::sync::Arc<dyn narf_filesystem::DirOps>,
        leaf: alloc::string::String,
        mount_id: u64,
    },
}

impl FastCreateResolution {
    fn mount_id(&self) -> u64 {
        match self {
            Self::Existing { mount_id, .. } | Self::Missing { mount_id, .. } => *mount_id,
        }
    }
}

/// Resolve the common `open(O_CREAT)` hit or miss in one forward VFS walk.
///
/// The ordinary open path first proves that no component is a symlink, then
/// resolves the missing leaf, then resolves its parent again for creation.
/// An existing regular leaf used to be looked up three times (miss probe,
/// symlink probe, and final resolution). When the path stays in one mount and
/// contains no symlink, retain either that already-resolved leaf or its proven
/// missing parent. Returning `None` is deliberately conservative: a symlink,
/// directory-only leaf, mount crossing, or lookup error takes the complete
/// resolver and retains all of its semantics.
fn resolve_create_fast(expanded: &str) -> Option<FastCreateResolution> {
    let (root, rel, mount_id) = current_single_mount_root(expanded)?;
    let components: alloc::vec::Vec<&str> = rel
        .split('/')
        .filter(|component| !component.is_empty())
        .collect();
    let (leaf, parents) = components.split_last()?;
    let (parent, mount_id) = if let Some(place) = checked_path::parent_place_of(expanded) {
        let (dir, _) = place.parent()?;
        (dir, place.walked_mount_id())
    } else {
        let parent_rel = parents.join("/");
        let parent = poll_blocking(narf_filesystem::resolve_directory_dentry_async(
            root,
            &parent_rel,
        ))
        .and_then(Result::ok)?;
        (parent.directory()?, mount_id)
    };
    if !parent.admits_caller() {
        return None;
    }

    let resolved = if let Some(node) = parent.lookup(leaf) {
        Some(Ok(node))
    } else {
        poll_blocking(parent.lookup_async(leaf))
    };
    match resolved {
        Some(Ok(node)) => {
            // Ordinary open follows a final symlink. Defer that case to the
            // mount-aware resolver; only a proven non-symlink leaf is safe to
            // carry directly into open_impl.
            if node.stat().mode.file_type == narf_filesystem::FileType::Symlink {
                return None;
            }
            return Some(FastCreateResolution::Existing {
                node,
                parent,
                mount_id,
            });
        }
        Some(Err(narf_filesystem::FsError::NotFound)) => {}
        _ => return None,
    }

    // Both file and directory namespaces must report a definite miss. A
    // directory-only final leaf falls back so ordinary directory open can
    // recover its DirOps shape.
    if !matches!(
        poll_blocking(parent.lookup_dir_async(leaf)),
        Some(Err(narf_filesystem::FsError::NotFound))
    ) {
        return None;
    }
    Some(FastCreateResolution::Missing {
        parent,
        leaf: alloc::string::String::from(*leaf),
        mount_id,
    })
}

/// Expand symlinks component-by-component through the current task's mount
/// table. This supplies the VFS boundary that a filesystem-local resolver
/// cannot cross after an absolute symlink target.
///
/// A symlink-free path in a single mount takes the O(depth) fast walk
/// ([`resolve_vfs_symlink_path_fast`]); anything with a symlink to expand,
/// or that crosses a mount boundary, falls through to the O(depth²) slow
/// per-prefix loop below (which re-selects the covering mount per component
/// and performs the splice / re-root / ELOOP handling).
pub(crate) fn resolve_vfs_symlink_path(
    path: &str,
    follow_final: bool,
) -> Option<alloc::string::String> {
    // A per-mount `MNT_NOSYMFOLLOW` applies here too, because it is a
    // property of the mount and not of the call; a refusal reaches the caller
    // as `None`, "could not resolve".
    //
    // Nothing on the way is checked: a path that a caller of the kernel names
    // goes through [`walk_path`].
    resolve_vfs_symlink_path_impl(path, follow_final, false, None, PtraceCreds::Fs)
        .ok()
        .map(|(resolved, _)| resolved)
}

/// The body of [`resolve_vfs_symlink_path`], reporting WHY it refused (-ELOOP
/// for a symlink that a scope or a mount forbids, -EXDEV for leaving the
/// permitted subtree or mount) and, where the dentry walk was asked, how that
/// ended. `search` collects the directories searched, and `creds` are the ids
/// that a `/proc/<pid>/fd/N` link on the way is followed by.
///
/// `stat_exe` stops at a final `/proc/<pid>/exe`: a stat walk can land directly
/// on the executable object. The others follow the link by the name of the file
/// that runs. Where that does not lead to it they get the path of the link back,
/// as they do for a descriptor without a name.
fn resolve_vfs_symlink_path_impl(
    path: &str,
    follow_final: bool,
    stat_exe: bool,
    mut search: Option<&mut narf_filesystem::PinnedSearch>,
    creds: PtraceCreds,
) -> Result<(alloc::string::String, Option<PinnedResolved>), i64> {
    use crate::errno::wire::{EACCES, ELOOP, EXDEV};
    let scope = current_resolve_scope();
    let task = current_task_id();

    // `RESOLVE_IN_ROOT` — "treat the directory referred to by dirfd as the
    // root directory". An absolute path is interpreted inside it, and `..`
    // cannot climb past it. That is chroot's rule, applied to one call, so
    // it reuses the same composition: prefix, then normalise, where
    // `normalize_abs` already stops `..` at the string root.
    let path_owned;
    let path = if scope.as_ref().is_some_and(|s| s.in_root) && path.starts_with('/') {
        let root = &scope.as_ref().expect("checked").root;
        // `openat2` reaches here with the path ALREADY joined onto the dirfd
        // by `sys_openat` (a relative openat2 path is resolved below the
        // directory it names), and `path`, `root`, and the resolver all speak
        // the same post-chroot view. So a relative input arrives already
        // rooted at `root`; prefixing `root` a SECOND time would double it
        // (`…/mount-rootfs/…/mount-rootfs/…`) and spuriously ENOENT — the
        // regression that failed every sandboxed daemon's ProtectKernelTunables
        // (`openat2(dirfd=mount-rootfs, "proc/sys/kernel/domainname",
        // RESOLVE_IN_ROOT)`), taking down dbus-broker/logind/udevd/userdbd.
        // Linux resolves such a path exactly once, rooted at the dirfd. Only a
        // genuinely-absolute input that is NOT already under the root still
        // needs the in-root prefix; `..`/symlink escapes are caught by the
        // within-root check in `finish` below regardless.
        if path_is_within(path, root) {
            path
        } else {
            path_owned = normalize_abs(&alloc::format!("{root}/{path}"));
            path_owned.as_str()
        }
    } else {
        path
    };

    // Under a scope the walk is the one to judge a `..`, and what it leads out
    // of: that may be a link which was not to be followed.
    let expanded = if scope.is_some() && path_has_dotdot(path) {
        alloc::string::String::from(path)
    } else {
        normalize_abs(path)
    };

    // Dentry-based scope checks (Refs #3177): `RESOLVE_BENEATH` /
    // `RESOLVE_IN_ROOT` compare the resolved dentry against the scope root
    // dentry, and `RESOLVE_NO_XDEV` is enforced inside the walk against
    // the dirfd's mount. The string forms below apply only when the walk
    // did not fully resolve (a path that does not exist yet) or the scope
    // root has no dentry (a detached mount's dirfd).
    // A scoped walk with a scope root pin (the dirfd's own mount and dentry)
    // starts AT that root and is bounded by it, as Linux's `path_init` sets
    // `nd->root` and the walk only ever moves from there: `..` stops at it
    // (`follow_dotdot`), an absolute symlink restarts at it (`nd_jump_root`),
    // and every mount it crosses is reached through the root. A result is
    // then inside the scope by construction; there is nothing to judge
    // afterwards, and no mountpoint dentry or recorded parent id is read.
    let scoped_resolved = scope.as_ref().filter(|sc| sc.is_scoped()).and_then(|sc| {
        let pin = sc.root_pin.as_ref()?;
        // `expanded` and `sc.root` are both host-absolute; the walk
        // below the root can only be what is below it.
        let rel = host_path_below(&expanded, &sc.root)?;
        let mut walker = pinned_scope_from(&scope, stat_exe);
        walker.beneath = sc.beneath;
        exempt_below(search.as_deref_mut(), &expanded, rel);
        run_pinned_walk(
            pin.clone(),
            pin.clone(),
            rel,
            follow_final,
            walker,
            search.as_deref_mut(),
        )
    });
    let walked_from_root = scoped_resolved.is_some();
    let finish = |resolved: PinnedResolved| {
        if let Some(sc) = scope.as_ref() {
            // No scope root pin to walk from (a detached mount's dirfd, or
            // a name the walk could not resolve): judge the rendered
            // HOST path against the HOST path of the scope root.
            if sc.is_scoped() && !walked_from_root && !path_is_within(&resolved.host_path, &sc.root)
            {
                return Err(EXDEV);
            }
        }
        Ok((resolved.host_path.clone(), Some(resolved)))
    };

    // The fast path proves the whole path resolves through real
    // directories with no symlink to expand — but only when no scope is
    // active: a scoped call needs the dentry checks above, which the fast
    // path's bare string cannot carry.
    if scope.is_none() {
        if let Some(resolved) = resolve_vfs_symlink_path_fast(&expanded, follow_final, &scope) {
            return Ok((resolved, None));
        }
    }
    // The fast walk bails here on a refusal as well as on a link it
    // cannot expand, so the pinned walk below re-derives which it was.

    // The slow per-component string loop is retired: the pinned walk
    // expands symlinks inline from the global root pin, crosses mounts by
    // dentry, and reports magic/exe links instead of spelling them.
    let walker_scope = pinned_scope_from(&scope, stat_exe);
    let resolved = match scoped_resolved {
        Some(resolved) => Some(resolved),
        None => resolve_host_pinned(
            task,
            &expanded,
            follow_final,
            walker_scope,
            search.as_deref_mut(),
        ),
    };
    let Some(resolved) = resolved else {
        // No pins yet, or a detached mount: the string funnel is the only
        // answer, and the fast path above already proved it needs no
        // expansion.
        return Ok((expanded, None));
    };
    // A refused symlink or a refused mount crossing stops the walk with
    // its error; a merely-missing component falls through to `finish`
    // with the partial render, and the downstream re-resolution produces
    // the errno, exactly as the string funnel did.
    match resolved.error {
        Some(narf_filesystem::FsError::SymlinkLoop) => return Err(ELOOP),
        Some(narf_filesystem::FsError::CrossDevice) => return Err(EXDEV),
        _ => {}
    }

    // A proc-fd link is a MAGIC link: following it reopens descriptor N,
    // it does not look up a literal pathname (Linux `proc_fd_link` ->
    // `nd_jump_link`). Its readlink text is a DESCRIPTION, and for an
    // anonymous descriptor — a pipe, socket, eventfd or memfd — that text
    // is `pipe:[12345]`, which names nothing; expanding it textually
    // failed the walk.
    //
    // So JUMP: land on the descriptor's own file and stop there, as
    // `nd_jump_link` does (an O_PATH|O_NOFOLLOW fd on a symlink names
    // the symlink). Every caller of this walk depends on that, not
    // just `open`: libacl's `acl_set_file` is `setxattr` on
    // `/proc/self/fd/N` (the udev `uaccess` ACL on `/dev/dri/card0`)
    // and systemd's `fchmod_opath` is `chmod` on it. A pathless
    // descriptor has no file to land on; hand the path back unchanged
    // and let `open_impl` reopen the descriptor itself.
    //
    // Also reached from OUTSIDE /proc: `/dev/fd` is a devtmpfs symlink
    // into procfs, so `/dev/fd/63` (bash process substitution) and
    // `/dev/stdin` meet the fd link here.
    if matches!(
        resolved.target,
        Some(narf_filesystem::PinnedTarget::MagicLink { .. })
    ) {
        if let Some(sc) = scope.as_ref() {
            // `nd_jump_link`: -ELOOP under RESOLVE_NO_MAGICLINKS,
            // and -EXDEV for any scoped lookup ("not currently
            // safe"). RESOLVE_NO_XDEV is the walk's mount check.
            if sc.no_magiclinks {
                return Err(ELOOP);
            }
            if sc.is_scoped() {
                return Err(EXDEV);
            }
        }
        let link = &resolved;
        let jumped = jump_magic_link(task, link, follow_final, walker_scope, search, creds);
        return match jumped {
            Some(jumped) => finish(jumped),
            None => finish(resolved),
        };
    }

    // A final `/proc/[pid]/exe` link, when the stat retry asked to stop
    // at it: the link node itself owes the `ptrace_may_access` check.
    // A real proc exe reached through an ordinary alias still owes the
    // target access check; never turn that refusal into ENOENT.
    if stat_exe
        && matches!(
            resolved.target,
            Some(narf_filesystem::PinnedTarget::ExeLink { .. })
        )
    {
        if let Some(sc) = scope.as_ref() {
            if sc.no_magiclinks {
                return Err(ELOOP);
            }
            if sc.is_scoped() {
                return Err(EXDEV);
            }
        }
        let name = match &resolved.target {
            Some(narf_filesystem::PinnedTarget::ExeLink { name }) => name.clone(),
            _ => unreachable!(),
        };
        let node = resolved
            .dir
            .directory()
            .and_then(|dir| poll_blocking(dir.lookup_async(&name)).and_then(|r| r.ok()));
        if let Some(node) = node.as_ref() {
            if proc_exe_node_landing(task, &**node).is_err() {
                return Err(EACCES);
            }
        }
        return finish(resolved);
    }

    finish(resolved)
}

/// Is `path` the same as `root`, or below it?
///
/// Component-wise, not a string prefix: `/rootfoo` must not count as inside
/// `/root`, and a `starts_with` would say it does — which is precisely the
/// lexical trickery `RESOLVE_BENEATH` exists to refuse.
fn path_is_within(path: &str, root: &str) -> bool {
    if root == "/" || root.is_empty() {
        return true;
    }
    let root = root.trim_end_matches('/');
    path == root
        || (path.len() > root.len()
            && path.starts_with(root)
            && path.as_bytes()[root.len()] == b'/')
}

/// The join-and-normalize half of [`resolve_cwd_path`] — the USER-VIEW
/// absolute path, before the chroot prefix. This is what CWD_TABLE must
/// store: chdir used to store the post-chroot result, so a chrooted
/// task's next RELATIVE open re-applied the prefix (`cd /proc` in the
/// alpine chroot → cwd "/mnt/proc" → open("stat") resolved
/// "/mnt/mnt/proc/stat" → busybox top's "can't open 'stat'"), and
/// getcwd leaked the host-side prefix into the container.
pub(crate) fn resolve_cwd_path_user(task: u64, path: &str) -> alloc::string::String {
    let joined = cwd_joined(task, path);
    match normalize_user_walk(task, &joined) {
        WalkedPath::User(path) => path,
        // A caller-view path cannot name a file outside the caller's root;
        // the host-producing resolvers below carry that jump.
        WalkedPath::Host(_) => normalize_abs(&joined),
    }
}

/// `path` made absolute against `task`'s cwd, not yet normalised.
fn cwd_joined(task: u64, path: &str) -> alloc::borrow::Cow<'_, str> {
    if path.starts_with('/') {
        alloc::borrow::Cow::Borrowed(path)
    } else {
        let mut joined = cwd_of(task);
        if !joined.ends_with('/') {
            joined.push('/');
        }
        joined.push_str(path);
        alloc::borrow::Cow::Owned(joined)
    }
}

/// An absolute pathname after [`normalize_user_walk`].
enum WalkedPath {
    /// In the caller's view, before its chroot prefix.
    User(alloc::string::String),
    /// Host-absolute: a proc-fd magic link jumped to a file outside the
    /// caller's root (a descriptor opened before a later chroot).
    Host(alloc::string::String),
}

/// [`normalize_abs`], plus `nd_jump_link` for each proc-fd magic link the
/// walk goes ON from.
///
/// `link_path_walk` follows every non-final symlink, and following
/// `/proc/self/fd/N` (or `thread-self`, or `<pid>`) installs the open file's
/// own path, from which the remaining components are walked — `..`
/// included, which climbs out of that file's real directory. Bun reaches
/// every name this way: it opens a directory `O_PATH` and then creates,
/// stats and renames `/proc/self/fd/N/<name>` (Claude Code's every file
/// write). Left in place, the name went to procfs, which has no `N/<name>`,
/// and every write failed ENOENT.
///
/// Only a descriptor that still has its name is jumped through here. One
/// with none (a pipe, a socket, a removed directory) is left as written: the
/// walk into procfs then fails, and its errno is classified as Linux's walk
/// would answer (`path_lookup_errno` stats the link, which lands on the
/// object: ENOTDIR for a non-directory, ENOENT under a dead directory).
/// A final magic link is left to the syscall, which decides whether to
/// follow it (O_NOFOLLOW, AT_SYMLINK_NOFOLLOW, lstat).
fn normalize_user_walk(task: u64, joined: &str) -> WalkedPath {
    // The common path has no fd link to jump; keep it allocation-light.
    if !joined.contains("/fd/") {
        return WalkedPath::User(normalize_abs(joined));
    }
    let components: alloc::vec::Vec<&str> = joined.split('/').collect();
    let mut out: alloc::vec::Vec<alloc::string::String> = alloc::vec::Vec::new();
    let mut host = false;
    // How much of `out` no `..` takes off: a root of the mount namespace.
    let mut fixed = 0usize;
    let mut jumps = 0usize;
    for (index, component) in components.iter().enumerate() {
        match *component {
            "" | "." => continue,
            ".." => {
                if out.len() > fixed {
                    out.pop();
                }
                continue;
            }
            name => out.push(alloc::string::String::from(name)),
        }
        let walked_on = components[index + 1..].iter().any(|next| !next.is_empty());
        if !walked_on || jumps >= SYMLOOP_MAX || out.len() < 2 || out[out.len() - 2] != "fd" {
            continue;
        }
        let prefix = alloc::format!("/{}", out.join("/"));
        let visible = if host {
            match visible_path_of(task, &prefix) {
                Some(visible) => alloc::string::String::from(visible),
                None => continue,
            }
        } else {
            prefix
        };
        let Some(ProcFdLanding::Path(target)) = proc_fd_landing(task, &visible) else {
            continue;
        };
        jumps += 1;
        let view = visible_path_of(task, &target).map(alloc::string::String::from);
        let (view, in_host) = match view {
            Some(view) => (view, false),
            None => (target, true),
        };
        host = in_host;
        fixed = if in_host {
            path_components(&with_mount_table(task, |table| table.root_above(&view)))
        } else {
            0
        };
        out = view
            .split('/')
            .filter(|part| !part.is_empty())
            .map(alloc::string::String::from)
            .collect();
    }
    let path = alloc::format!("/{}", out.join("/"));
    if host {
        WalkedPath::Host(path)
    } else {
        WalkedPath::User(path)
    }
}

/// Resolve an absolute path to a [`DirOps`] if (and only if) it names a
/// directory. Mirrors the segment-walk in `sys_getdents64` /
/// `sys_readdir`: pick the longest-matching mount, then descend by
/// `lookup_dir_async` per path component.
/// True if `path` is a proper ancestor directory of an existing mount
/// point (e.g. `/sys/fs` when `/sys/fs/cgroup` is mounted). In NARF's flat
/// mount model such an intermediate component has no real node in the
/// underlying filesystem, but it must resolve and stat as a directory:
/// systemd's `mkdir_parents_safe` mkdir()s each path component then
/// `newfstatat()`s it to confirm it is a directory, and cg_create fails
/// (ENOENT/EEXIST mismatch) if mkdir and stat disagree. Both `sys_mkdir`
/// (→ EEXIST) and the dir-aware stat resolver (→ synthetic S_IFDIR) use
/// this so the two views stay consistent.
fn path_is_mount_ancestor(path: &str) -> bool {
    let p = path.trim_end_matches('/');
    if p.is_empty() {
        return false;
    }
    narf_filesystem::registry()
        .list()
        .iter()
        .any(|m| m.len() > p.len() && m.starts_with(p) && m.as_bytes()[p.len()] == b'/')
}

/// `fs/posix_acl.c::posix_acl_create` at the syscall boundary: what a new
/// inode's mode should be, and which ACLs it should carry, given the parent
/// directory it is being created in.
///
/// The umask lives here, not in the filesystem, and Linux's rule is that
/// the two are alternatives — "the umask applies ONLY when the parent has
/// no default ACL". A directory with `setfacl -d` set is exactly the case
/// where a process umask must NOT narrow the result, which is the whole
/// point of setting one on a shared group directory.
///
/// Returns the creation mode plus the raw `system.posix_acl_{access,
/// default}` payloads to install, if any.
pub(crate) struct InheritedAcls {
    pub mode: u16,
    /// Owner for the new inode — `inode_init_owner`'s `uid`, always the
    /// creating task's fsuid.
    pub uid: u32,
    /// Group for the new inode. Normally the creating task's fsgid, but a
    /// parent directory carrying S_ISGID hands down its OWN group instead.
    pub gid: u32,
    pub access: Option<alloc::vec::Vec<u8>>,
    pub default: Option<alloc::vec::Vec<u8>>,
}

impl InheritedAcls {
    /// The mode to make the inode with: [`Self::mode`], or with an access ACL
    /// still to be stored only the owner's half of it. The other half says what
    /// the ACL's mask and others may, and not whom the ACL keeps out.
    pub(crate) fn born_mode(&self) -> u16 {
        if self.access.is_some() {
            self.mode & 0o7700
        } else {
            self.mode
        }
    }
}

/// `fs/inode.c::inode_init_owner` — who a new inode belongs to, and
/// whether a new directory is born setgid:
///
/// ```text
/// inode_fsuid_set(inode, idmap);
/// if (dir && dir->i_mode & S_ISGID) {
///         inode->i_gid = dir->i_gid;
///         /* Directories are special, and always inherit S_ISGID */
///         if (S_ISDIR(mode))
///                 mode |= S_ISGID;
/// } else
///         inode_fsgid_set(inode, idmap);
/// ```
///
/// This is how a shared group directory works at all: `chgrp staff dir;
/// chmod g+s dir` makes everything created inside it belong to `staff`
/// whatever group the creator is in, and the S_ISGID on a new
/// subdirectory is what keeps that true all the way down. NARF stamped
/// the creator's fsgid unconditionally, so the group never propagated and
/// the bit never appeared on a child directory.
///
fn inode_init_owner(
    parent: &dyn narf_filesystem::DirOps,
    is_dir: bool,
    mode: &mut u16,
) -> (u32, u32) {
    let (fsuid, fsgid) = current_fs_ids();
    let (_, dir_gid) = parent.dir_owners();
    if parent.dir_mode() & 0o2000 != 0 {
        if is_dir {
            *mode |= 0o2000;
        }
        (fsuid, dir_gid)
    } else {
        (fsuid, fsgid)
    }
}

/// `fs/inode.c::mode_strip_sgid`, run by `vfs_prepare_mode` before the
/// filesystem ever sees the mode:
///
/// ```text
/// if ((mode & (S_ISGID | S_IXGRP)) != (S_ISGID | S_IXGRP)) return mode;
/// if (S_ISDIR(mode) || !dir || !(dir->i_mode & S_ISGID))   return mode;
/// if (in_group_or_capable(idmap, dir, i_gid_into_vfsgid(idmap, dir)))
///                                                          return mode;
/// return mode & ~S_ISGID;
/// ```
///
/// The case it closes: a setgid directory hands its group to every new
/// file, so a caller who is NOT in that group could otherwise create a
/// group-executable set-group-ID binary owned by a group it does not
/// belong to — manufacturing privilege out of write access to a shared
/// directory. Directories are exempt because their S_ISGID is
/// inheritance, not privilege.
fn mode_strip_sgid(parent: &dyn narf_filesystem::DirOps, is_dir: bool, mode: u16) -> u16 {
    if mode & 0o2010 != 0o2010 || is_dir {
        return mode;
    }
    if parent.dir_mode() & 0o2000 == 0 {
        return mode;
    }
    let (dir_uid, dir_gid) = parent.dir_owners();
    if crate::handlers::task_in_group_or_capable(current_task_id(), dir_uid, dir_gid) {
        return mode;
    }
    mode & !0o2000
}

pub(crate) fn inherit_acls_from_parent(
    parent: &dyn narf_filesystem::DirOps,
    raw_mode: u16,
    is_dir: bool,
) -> InheritedAcls {
    let mut mode = raw_mode;
    // `inode_init_owner` runs BEFORE `simple_acl_create`, and the ACL /
    // umask narrowing below only ever touches the low nine bits
    // (`posix_acl_create_masq` re-applies `*mode_p & ~S_IRWXUGO`), so an
    // inherited S_ISGID survives it.
    let (uid, gid) = inode_init_owner(parent, is_dir, &mut mode);
    mode = mode_strip_sgid(parent, is_dir, mode);
    let umask = current_umask() as u16;
    let parent_default = parent
        .default_acl()
        .and_then(|blob| narf_filesystem::PosixAcl::from_xattr(&blob).ok().flatten());
    match narf_filesystem::posix_acl_create(
        parent_default.as_ref(),
        is_dir,
        false,
        &mut mode,
        umask,
    ) {
        Ok(inherited) => InheritedAcls {
            mode,
            uid,
            gid,
            access: inherited.access_acl.map(|acl| acl.to_xattr()),
            default: inherited.default_acl.map(|acl| acl.to_xattr()),
        },
        // A parent whose stored default ACL will not decode cannot be
        // inherited from; fall back to the plain umask path rather than
        // failing a create.
        Err(_) => InheritedAcls {
            mode: mode & !(umask & 0o777),
            uid,
            gid,
            access: None,
            default: None,
        },
    }
}

/// The part of `ext4_init_acl` / `simple_acl_create` that stores the access ACL
/// a new inode is born with, which completes the mode
/// ([`InheritedAcls::born_mode`]). A file that cannot be given it must not stay.
/// On a filesystem that has a default ACL but takes none for this kind of node,
/// the node is its owner's alone.
fn init_access_acl(
    node: &dyn narf_filesystem::FileOps,
    inherited: &InheritedAcls,
) -> Result<(), narf_filesystem::FsError> {
    let Some(blob) = inherited.access.as_ref() else {
        return Ok(());
    };
    let name = narf_filesystem::AclType::Access.xattr_name();
    match poll_blocking(node.set_xattr(name, blob, 0)) {
        Some(Err(narf_filesystem::FsError::Unsupported)) => Ok(()),
        // Setting an ACL takes the set-group-ID bit from one who is not in the
        // group (`posix_acl_update_mode`), being born with one does not.
        Some(Ok(())) if node.stat().mode.perms != inherited.mode => {
            poll_blocking(node.set_perms(inherited.mode))
                .unwrap_or(Err(narf_filesystem::FsError::Interrupted))
        }
        stored => stored.unwrap_or(Err(narf_filesystem::FsError::Interrupted)),
    }
}

/// [`init_access_acl`] for a directory, which also keeps the default ACL of its
/// parent.
pub(crate) fn init_dir_acls(
    dir: &dyn narf_filesystem::DirOps,
    inherited: &InheritedAcls,
) -> Result<(), narf_filesystem::FsError> {
    let set = |kind: narf_filesystem::AclType, blob: &[u8]| {
        poll_blocking(dir.set_xattr(kind.xattr_name(), blob, 0))
            .unwrap_or(Err(narf_filesystem::FsError::Interrupted))
    };
    if let Some(blob) = inherited.default.as_ref() {
        set(narf_filesystem::AclType::Default, blob)?;
    }
    if let Some(blob) = inherited.access.as_ref() {
        set(narf_filesystem::AclType::Access, blob)?;
        // As for a file: the set-group-ID bit is inherited, whoever asks.
        if dir.dir_mode() != inherited.mode {
            return poll_blocking(dir.set_dir_mode_async(inherited.mode))
                .unwrap_or(Err(narf_filesystem::FsError::Interrupted));
        }
    }
    Ok(())
}

pub(crate) fn resolve_dir_absolute(
    path: &str,
) -> Option<alloc::sync::Arc<dyn narf_filesystem::DirOps>> {
    if let Some(place) = checked_path::place_of(path) {
        if let Some((file, _)) = place.open_file() {
            return file.as_dir();
        }
        if let Some(dir) = place.end_directory() {
            return dir.directory();
        }
    }
    current_resolve_absolute(path, |fs, root, rel| {
        // A mount of a file has no directory at its exact mount root.
        if rel.is_empty() && fs.root_file().is_some() {
            return None;
        }
        let dentry = poll_blocking(narf_filesystem::resolve_directory_dentry_async(root, rel))
            .and_then(Result::ok)?;
        dentry.directory()
    })
    .flatten()
}

/// Resolve a host-absolute path to the directory dentry it names, plus the
/// covering mount's id — the dentry half of a `struct path` for it, what
/// `set_fs_pwd` / `set_fs_root` pin. Mirrors [`resolve_dir_absolute`]
/// but keeps the dentry instead of the `DirOps`; a mount of a file has no
/// directory at its exact root.
///
/// The directory walk does not follow symlinks (fast or slow path gives up
/// on one), so a path that still names one is expanded first — the same
/// expansion `sys_chdir` applies before its own walk. Resolves in the
/// calling task's mount namespace, as [`resolve_dir_absolute`] does.
/// `None` when the name does not resolve to a directory (including a
/// symlink loop): the caller keeps the string state and leaves the pin
/// alone. Refs #3177.
fn resolve_dir_dentry_absolute(
    path: &str,
) -> Option<(alloc::sync::Arc<narf_filesystem::Dentry>, u64)> {
    fn walk(path: &str) -> Option<(alloc::sync::Arc<narf_filesystem::Dentry>, u64)> {
        current_resolve_absolute_with_root_identity(path, |fs, root, rel, (mount_id, _)| {
            if rel.is_empty() && fs.root_file().is_some() {
                return None;
            }
            if rel.is_empty() {
                return Some((root, mount_id));
            }
            poll_blocking(narf_filesystem::resolve_directory_dentry_async(root, rel))
                .and_then(Result::ok)
                .map(|dentry| (dentry, mount_id))
        })
        .flatten()
    }
    walk(path).or_else(|| resolve_vfs_symlink_path(path, true).and_then(|expanded| walk(&expanded)))
}

/// Resolve a path to its file-shaped node in the current task's mount
/// namespace. `follow_final` mirrors Linux's `LOOKUP_FOLLOW` choice for the
/// chmod/chown families.
pub(crate) fn resolve_file_absolute_ext(
    path: &str,
    follow_final: bool,
) -> Option<alloc::sync::Arc<dyn narf_filesystem::FileOps>> {
    if let Some((file, _)) = checked_path::open_file_at(path) {
        return Some(file);
    }
    // Only the walk follows links: it has the mount table, and checks the way.
    let follow_final = follow_final && !checked_path::is_walked(path);
    current_resolve_absolute(path, |fs, root, rel| {
        if rel.is_empty() {
            fs.root_file()
        } else {
            poll_blocking(narf_filesystem::resolve_async_dentry_ext(
                root,
                rel,
                follow_final,
            ))
            .and_then(Result::ok)
        }
    })
    .flatten()
    .filter(|file| !checked_path::is_replaced(path, file))
}

/// Apply Linux `*at` anchoring before the ordinary cwd/chroot rewrite.
/// Absolute paths ignore `dirfd`; relative paths require `AT_FDCWD` or an
/// open directory fd. Errors are negative Linux errno values.
pub(crate) fn resolve_at_path(
    task: u64,
    dirfd: i64,
    raw: &str,
) -> Result<alloc::string::String, i64> {
    const AT_FDCWD: i64 = -100;
    let dirfd = dirfd as i32 as i64;
    if raw.starts_with('/') || dirfd == AT_FDCWD {
        return Ok(alloc::string::String::from(raw));
    }
    if dirfd < 0 {
        return Err(-EBADF); // -EBADF
    }
    let is_directory = fd::with_table(task, |table| {
        table
            .get(dirfd as u32)
            .map(|entry| entry.ops.as_dir().is_some())
    })
    .flatten()
    .ok_or(-EBADF)?;
    if !is_directory {
        return Err(-ENOTDIR); // -ENOTDIR
    }
    // A walk from a directory fd starts at that directory, whatever the
    // caller's root is now (`path_init` takes `f.file->f_path`). The fd path
    // is recorded host-absolute; inside the current root it is expressed in
    // the caller's view as before. Outside it — an fd opened before a later
    // chroot, which is how Chromium's sandbox keeps `/proc` after chrooting
    // into an empty directory — no view path names it, so the joined host
    // path is marked to bypass re-rooting.
    if let Some(host) = crate::mqueue::fd_path(task, dirfd as u32) {
        // L3 (Refs #3177): anchor on the directory the pinned walk
        // reaches for the recorded fd path, not on the recorded spelling
        // itself — a rename of an ancestor between open and use no
        // longer redirects the walk. When the walk cannot resolve it
        // (a detached fd — L5 records the dentry at open time), fall
        // back to the recorded string.
        let base = resolve_host_pinned(task, &host, true, Default::default(), None)
            .filter(|r| r.fully_resolved)
            .map(|r| r.host_path)
            .unwrap_or(host);
        // The walk renders HOST coordinates, and every caller re-roots what
        // this returns, so a directory inside the root goes back in the
        // caller's view. Returned as rendered, a task chrooted at `/mnt`
        // looked `readlinkat(fd_of("/etc"), "x")` up at `/mnt/mnt/etc/x`.
        return Ok(match visible_path_of(task, &base) {
            Some(visible) => alloc::format!("{}/{}", visible.trim_end_matches('/'), raw),
            None => alloc::format!("{}{}/{}", HOST_ANCHORED, base.trim_end_matches('/'), raw),
        });
    }
    let base = fd_path_for_task(task, dirfd as u32).ok_or(-EBADF)?;
    Ok(alloc::format!("{}/{}", base.trim_end_matches('/'), raw))
}

/// [`resolve_at_path`], with where the walk starts for [`walk_path`].
pub(crate) fn resolve_at_path_from(
    task: u64,
    dirfd: i64,
    raw: &str,
) -> Result<(alloc::string::String, WalkStart), i64> {
    const AT_FDCWD: i32 = -100;
    let joined = resolve_at_path(task, dirfd, raw)?;
    let start = if raw.starts_with('/') || dirfd as i32 == AT_FDCWD {
        WalkStart::default()
    } else {
        // Its name may lead elsewhere by now: see `PinnedSearch`.
        WalkStart {
            len: joined.len() - raw.len(),
            held: fd_inode(task, dirfd as u32),
        }
    };
    Ok((joined, start))
}

/// Whether what is mounted at the host path `path` is a procfs. A path below
/// `/proc` has the form of a magic link in any root, but it is one in a procfs
/// alone.
fn is_on_procfs(path: &str) -> bool {
    let fs = match current_mount_namespace() {
        Some(ns) => ns.fs_arc_at(path),
        None => narf_filesystem::registry().fs_arc_at(path),
    };
    fs.is_some_and(|fs| fs.name() == "proc")
}

/// Whether fd `n`'s file is reachable by path from `task`'s current root.
/// A descriptor opened before a later chroot can name a file outside it.
pub(crate) fn fd_file_within_root(task: u64, n: u32) -> bool {
    let Some(root) = root_dir_prefix(task).filter(|root| root != "/") else {
        return true;
    };
    crate::mqueue::fd_path(task, n).is_none_or(|host| path_at_or_under(&host, &root))
}

/// Marks a path [`resolve_at_path`] already anchored host-absolute, outside
/// the caller's root: the user-path to host-path conversions
/// ([`resolve_cwd_path`], [`apply_chroot`]) pass it through un-rooted. A
/// leading NUL cannot come from userspace, whose pathnames are C strings.
const HOST_ANCHORED: &str = "\0";

/// Stat an absolute path, handling both files and directories.
/// Files come from the FileOps `stat()`; directories (mount roots and
/// sub-directories alike) synthesise a `DIR_RW`-shaped stat so callers
/// see `S_IFDIR`. Returns `None` only when the path names nothing.
pub(crate) fn stat_path_dir_aware(path: &str) -> Option<narf_filesystem::Stat> {
    stat_ino_path_dir_aware(path).ok().map(|(s, ..)| s)
}

// Same resolution as `stat_path_dir_aware`, but also returns the file's
// real inode number (0 for synthetic FS / dir-root synthesis). Used by
// the stat/statx handlers so the Linux `st_ino` is a stable per-file id
// rather than a size-derived hash that aliases same-size DSOs.
/// `fs/namei.c::link_path_walk` — why did this path walk fail?
///
/// A resolver that reports only "no" forces every caller to guess, and the
/// guess they all made was -ENOENT. But Linux distinguishes:
///
/// ```text
/// /* link_path_walk, per non-final component */
/// if (unlikely(!d_can_lookup(nd->path.dentry)))
///         return -ENOTDIR;
/// ```
///
/// so `stat("/etc/passwd/foo")` is -ENOTDIR, not -ENOENT — a real
/// distinction, because ENOENT invites a caller to create the path while
/// ENOTDIR says the prefix is a file and creating it never will work.
/// Configure scripts and package installers branch on exactly this.
///
/// Classification runs only on the FAILURE path, so the cost (one stat per
/// ancestor) is never paid by a successful lookup. It walks the ancestors
/// in order and stops at the first one that is absent (-ENOENT, since no
/// later component can be reached) or is not a directory (-ENOTDIR).
///
/// -ELOOP is classified the same way. `fs/namei.c` gives up after
/// MAXSYMLINKS hops; the resolver reports that as
/// [`narf_filesystem::FsError::SymlinkLoop`], distinct from any other
/// resolution failure, and [`path_symlink_loop`] asks for exactly it. Without
/// that distinction a cycle came back as -ENOENT, which tells a caller the
/// name is free — so `mkdir` on it fails with EEXIST it cannot explain, and a
/// shell following `a -> b -> a` reports "No such file" for a link that
/// plainly exists.
///
/// `first` is the error the caller's own lookup of `path` failed with, when
/// it has one: Linux returns the lookup's error as it is (`filename_lookup`
/// → `link_path_walk`), so a walk that could not be carried out (EIO, EINTR
/// for a killed caller, ENOMEM) is that error, never re-asked. Walking the
/// path again to find out would answer a different question — a transient
/// EIO gone by the second walk came back as ENOENT, telling the caller the
/// name is free. Only a caller with no error of its own (`None`, a lookup
/// that reports none) has the path walked again for one.
///
/// Search permission is not asked about: the walk of `path` ([`walk_path`]) did,
/// and it need not be allowed from the root on, since a walk may start at a
/// descriptor or the working directory.
fn path_lookup_errno(path: &str, first: Option<narf_filesystem::FsError>) -> i64 {
    match first {
        // A proc magic-link access refusal is already the walk's answer
        // (proc_fd_access_allowed -> -EACCES), not an ENOENT to reclassify.
        Some(narf_filesystem::FsError::PermissionDenied) => return EACCES,
        Some(error) if error.stops_lookup() => return copy_fs_errno(error),
        Some(_) => {}
        None => {
            if let Some(error) = path_walk_failure(path) {
                return copy_fs_errno(error);
            }
        }
    }
    let trimmed = path.trim_end_matches('/');
    // No parent to walk (""/"/"/"foo") — nothing can be a non-directory.
    let Some((parent, leaf)) = trimmed.rsplit_once('/') else {
        return ENOENT;
    };
    let mut prefix = alloc::string::String::new();
    for comp in parent.split('/').filter(|c| !c.is_empty()) {
        // A component longer than NAME_MAX cannot exist, and the lookup of
        // it in the (already searchable) directory walked so far fails —
        // see `name_too_long_in`. It is decided before this component's
        // own type/search checks, exactly where `walk_component` runs.
        if name_too_long_in(&prefix, comp) {
            return ENAMETOOLONG;
        }
        prefix.push('/');
        prefix.push_str(comp);
        // Non-final components are always followed, as in a real walk.
        match stat_ino_path_dir_aware_ext(&prefix, true) {
            Ok((st, ..)) => {
                if st.mode.file_type != narf_filesystem::FileType::Dir {
                    return ENOTDIR;
                }
            }
            // This ancestor did not resolve: its lookup's own error. A
            // cycle stops the walk just as a missing component does, but
            // means something quite different.
            Err(error) if error.stops_lookup() => return copy_fs_errno(error),
            Err(narf_filesystem::FsError::PermissionDenied) => return EACCES,
            Err(narf_filesystem::FsError::SymlinkLoop) => return ELOOP,
            Err(_) => return ENOENT,
        }
    }
    // Every ancestor resolved. An over-long leaf can be neither a file nor
    // a link, so it is decided ahead of the cycle probe.
    if name_too_long_in(&prefix, leaf) {
        return ENAMETOOLONG;
    }
    // Every ancestor resolved, so any cycle is in the final component.
    let looped = match first {
        Some(error) => error == narf_filesystem::FsError::SymlinkLoop,
        None => path_symlink_loop(path),
    };
    if looped {
        return ELOOP;
    }
    ENOENT
}

/// Whether the calling task gets to the open file `ops` by its name `name`.
/// Something may be mounted over it since it was opened, or only the mount
/// namespace that it was opened in has it there.
///
/// LINUX-GAP: with `goes_on` a directory that is covered counts as the one that
/// covers it, as a walk that goes on from there goes by the path of it.
#[inline(never)]
fn leads_to(
    name: &crate::fd::names::FileName,
    ops: &alloc::sync::Arc<dyn narf_filesystem::FileOps>,
    goes_on: bool,
) -> bool {
    use narf_filesystem::HeldInode;
    if !name.leads_there() {
        return false;
    }
    let Some(opened_on) = name.mount_id else {
        return true;
    };
    let ns = current_mount_namespace();
    let table = match ns.as_ref() {
        Some(ns) => ns.store(),
        None => narf_filesystem::registry(),
    };
    // `pivot_root` gives the mounts new ids.
    let is_same = |id| id == opened_on || table.mount_aliases(id).contains(&opened_on);
    let there = table.mount_identity_at(&name.path);
    if there.is_some_and(|(id, _)| is_same(id)) {
        return true;
    }
    if table.mount_by_id(opened_on).is_some() {
        return goes_on && name.is_dir;
    }
    let opened = HeldInode::of_file(ops.clone());
    if !name.is_dir {
        return resolve_file_absolute_ext(&name.path, false)
            .is_some_and(|file| HeldInode::of_file(file).is(&opened));
    }
    resolve_dir_absolute(&name.path).is_some_and(|dir| {
        let one_filesystem = dir.inode_attrs().dev == ops.inode_attrs().dev;
        let there = HeldInode::Dir(dir);
        there.is(&opened) || (one_filesystem && !there.is_another(&opened))
    })
}

/// The host path `path` as `task` can walk it, though it be outside its root.
fn name_for(task: u64, path: &str) -> alloc::string::String {
    match visible_path_of(task, path) {
        Some(path) => alloc::string::String::from(path),
        None => alloc::format!("{HOST_ANCHORED}{path}"),
    }
}

/// The path, in the view of `task`, of the file that `link` of `owner` leads to:
/// `owner` may have another root, and the file may be outside that of `task`,
/// where it is [`HOST_ANCHORED`]. `None` for a file that no path leads to.
fn linked_path(task: u64, owner: u64, link: OpenLink) -> Option<alloc::string::String> {
    match open_file_landing(owner, link)? {
        ProcFdLanding::Path(path) => Some(name_for(task, &path)),
        _ => None,
    }
}

/// `proc_pid_get_link`'s `proc_fd_access_allowed`: whether `task` may follow
/// the links in the `fd` directory of `owner`.
fn may_follow_proc_fd(task: u64, owner: u64, creds: PtraceCreds) -> bool {
    owner == task || ptrace_may_access_mode(task, owner, creds)
}

/// The descriptor a `/proc/self/fd/N`, `/proc/thread-self/fd/N` or
/// `/proc/<pid>/fd/N` link (caller view) refers to: `(owning task, N)`.
/// See [`proc_dir_task`] for the tasks. A pid that names no task is not a link
/// to anything; the ordinary walk then reports it.
fn proc_fd_link_owner(task: u64, user_path: &str) -> Option<(u64, u32)> {
    let n = parse_proc_self_fd(user_path)?;
    let (who, _) = user_path.strip_prefix("/proc/")?.split_once("/fd/")?;
    // By the directory: something may be mounted on the link itself.
    let (dir, _) = user_path.rsplit_once('/')?;
    if !is_on_procfs(&apply_chroot(dir)) {
        return None;
    }
    Some((proc_dir_task(task, who)?, n))
}

/// The task that `/proc/<who>` is about, for a caller `task`: `self`,
/// `thread-self`, `<pid>` or `<pid>/task/<tid>`.
///
/// `self` and `thread-self` are the caller, whose thread shares the
/// process's table; a pid is resolved in the caller's pid namespace
/// (`find_task_by_vpid`), the namespace NARF's procfs lists pids in. A walk
/// leaves neither of the two words: it goes on along `<pid>` and
/// `<pid>/task/<tid>`, of the caller's own.
fn proc_dir_task(task: u64, who: &str) -> Option<u64> {
    let find = |nr: &str| find_task_by_vpid(task, nr.parse::<i32>().ok()?);
    let Some((process, thread)) = who.split_once("/task/") else {
        return match who {
            "self" | "thread-self" => Some(task),
            pid => find(pid),
        };
    };
    let process = match process {
        "self" => task,
        pid => find(pid)?,
    };
    // `proc_task_lookup`: `same_thread_group(leader, task)`.
    find(thread).filter(|&thread| same_thread_group(process, thread))
}

/// Whether `who` in `/proc/<who>/` has the form of a task's directory:
/// [`proc_dir_task`].
fn is_proc_task_dir(who: &str) -> bool {
    let is_pid = |nr: &str| nr.parse::<u64>().is_ok();
    match who.split_once("/task/") {
        Some((process, thread)) => (process == "self" || is_pid(process)) && is_pid(thread),
        None => matches!(who, "self" | "thread-self") || is_pid(who),
    }
}

/// Where FOLLOWING a proc-fd magic link lands. `proc_fd_link` hands
/// `nd_jump_link` the open file's own `f_path`: the walk goes on from the
/// file itself, never from the link's readlink text, which for a file with
/// no name (`pipe:[ino]`) names nothing.
pub(crate) enum ProcFdLanding {
    /// The open file still has its name: the host path of it.
    Path(alloc::string::String),
    /// The open file has no name a walk could take — a pipe, socket,
    /// anonymous inode or memfd, or a file whose name was removed: the
    /// object itself.
    Object(alloc::sync::Arc<dyn narf_filesystem::FileOps>),
    /// Another process's descriptor, which the caller may not reach
    /// ([`may_follow_proc_fd`]): EACCES.
    Refused,
}

/// `user_path` (caller view, absolute, normalised) followed as a proc-fd
/// magic link. `None` when it is not one, and when it names no open
/// descriptor — that is a missing entry of the fd directory, which the
/// ordinary walk reports as ENOENT just as Linux's lookup does.
pub(crate) fn proc_fd_landing(task: u64, user_path: &str) -> Option<ProcFdLanding> {
    proc_fd_landing_as(task, user_path, PtraceCreds::Fs)
}

/// [`proc_fd_landing`] by the ids that `creds` names: `access(2)` walks with
/// the real ones.
pub(crate) fn proc_fd_landing_as(
    task: u64,
    user_path: &str,
    creds: PtraceCreds,
) -> Option<ProcFdLanding> {
    let (owner, n) = proc_fd_link_owner(task, user_path)?;
    open_link_landing(task, owner, OpenLink::Fd(n), creds)
}

/// Where `link` of `owner` leads `task`.
fn open_link_landing(
    task: u64,
    owner: u64,
    link: OpenLink,
    creds: PtraceCreds,
) -> Option<ProcFdLanding> {
    if !may_follow_proc_fd(task, owner, creds) {
        return Some(ProcFdLanding::Refused);
    }
    open_file_landing(owner, link)
}

/// Where the program that `owner` runs is, for the calling task. Its name may
/// be gone, or lead the caller to something else: what is mounted over it, or
/// what another mount namespace has there.
#[inline(never)]
fn executable_landing(owner: u64) -> Option<ProcFdLanding> {
    let Some(exe) = executable_of(owner) else {
        // Known by name alone: see `runs_by_name`.
        let name = executable_name_of(owner)?;
        let host = match (name.strip_prefix(HOST_ANCHORED), root_dir_prefix(owner)) {
            (Some(host), _) => alloc::string::String::from(host),
            (None, Some(root)) if root != "/" => alloc::format!("{root}{name}"),
            _ => alloc::string::String::from(name.as_str()),
        };
        return Some(ProcFdLanding::Path(host));
    };
    let is_there = |name: &crate::fd::names::FileName| {
        // On its own mount, whose flags count, and not on another namespace's
        // copy of it (`check_mnt`).
        let is_other_mount = |id| current_mount_id_at(&name.path) != Some(id);
        if name.deleted || name.mount_id.is_some_and(is_other_mount) {
            return false;
        }
        let running = narf_filesystem::HeldInode::of_file(exe.ops.clone());
        resolve_file_absolute_ext(&name.path, false)
            .is_some_and(|file| narf_filesystem::HeldInode::of_file(file).is(&running))
    };
    let name = exe.opened.as_ref().and_then(|opened| opened.name());
    Some(match name {
        Some(name) if is_there(&name) => {
            ProcFdLanding::Path(alloc::string::String::from(&*name.path))
        }
        _ => ProcFdLanding::Object(exe.ops),
    })
}

/// Where the open file that `link` of `owner` leads to is. The caller may follow
/// the link ([`may_follow_proc_fd`]).
fn open_file_landing(owner: u64, link: OpenLink) -> Option<ProcFdLanding> {
    let OpenLink::Fd(n) = link else {
        return executable_landing(owner);
    };
    let (ops, name) = crate::fd::with_table(owner, |table| {
        Some((
            table.get(n)?.ops.clone(),
            table
                .description(n)
                .and_then(|description| description.name()),
        ))
    })
    .flatten()?;
    if internal_file_path(&*ops).is_some() {
        return Some(ProcFdLanding::Object(ops));
    }
    Some(match name {
        Some(name) if leads_to(&name, &ops, true) => {
            ProcFdLanding::Path(alloc::string::String::from(&*name.path))
        }
        _ => ProcFdLanding::Object(ops),
    })
}

/// The stat tuple of an object a walk landed on rather than looked up.
fn path_stat_of(ops: &dyn narf_filesystem::FileOps) -> PathStat {
    let (uid, gid) = ops.owners();
    (
        ops.stat(),
        ops.ino(),
        ops.rdev(),
        uid,
        gid,
        ops.inode_attrs(),
    )
}

/// The object that a chmod or chown by name is about. Errors are negative
/// errnos.
fn resolve_setattr_at(
    task: u64,
    dirfd: i64,
    raw: &str,
    follow_final: bool,
) -> Result<CheckedPath, i64> {
    let path = walk_path_at(task, dirfd, raw)?;
    if !follow_final {
        return Ok(path);
    }
    // A link such as /var/run -> ../run can select a different mount.
    // Expand it before inode lookup and the target mount's write check.
    path.follow_to_open_file(false)
}

/// A node found by [`user_path_lookup`].
pub(crate) struct LookedUpPath {
    /// Host-view absolute path (chroot applied), for resolver calls. A final
    /// symlink was followed, if it was to be.
    pub(crate) path: CheckedPath,
    pub(crate) stat: narf_filesystem::Stat,
    pub(crate) uid: u32,
    pub(crate) gid: u32,
}

/// `fs/namei.c::user_path_at(dfd, name, flags, &path)` errno shape for the
/// syscalls that only need "find the node, or say why not":
///
/// ```text
///   getname():          ""                    -> -ENOENT (no LOOKUP_EMPTY)
///   link_path_walk():   non-dir component     -> -ENOTDIR
///                       unsearchable dir      -> -EACCES
///                       symlink cycle         -> -ELOOP
///   LOOKUP_DIRECTORY or a trailing '/' on a non-directory -> -ENOTDIR
/// ```
///
/// `dirfd` follows [`resolve_at_path`] (-EBADF / -ENOTDIR). Errors are
/// POSITIVE errnos. `follow` is `LOOKUP_FOLLOW` for the final component.
pub(crate) fn user_path_lookup(
    task: u64,
    dirfd: i64,
    raw: &str,
    follow: bool,
    directory: bool,
) -> Result<LookedUpPath, i64> {
    if raw.is_empty() {
        return Err(ENOENT);
    }
    let mut path = walk_path_at(task, dirfd, raw).map_err(|errno| -errno)?;
    // A trailing slash forces the final component to be followed and to be
    // a directory (`LOOKUP_FOLLOW | LOOKUP_DIRECTORY` in `path_lookupat`).
    let trailing_slash = raw.len() > 1 && raw.ends_with('/');
    let follow_final = follow || trailing_slash;
    // `/proc/<pid>/fd/N` is a magic link: following it does not re-walk the
    // link text, it jumps to the fd's own file (`proc_fd_link` ->
    // `nd_jump_link`) and the walk ends there. An O_PATH|O_NOFOLLOW fd on a
    // symlink therefore resolves to the symlink itself — systemd's sd-event
    // watches /etc/localtime exactly this way (inotify_add_watch on
    // /proc/self/fd/N). Re-walking the text followed /etc/localtime to its
    // target, or failed with ENOENT, which systemd reports as EBADF.
    if follow_final {
        path = path.follow_to_open_file(false).map_err(|errno| -errno)?;
    }
    let follow_final = path.follows(follow_final);
    let (stat, _ino, _rdev, uid, gid, _attrs) =
        match stat_ino_path_dir_aware_ext(&path, follow_final) {
            Ok(found) => found,
            Err(error) => return Err(path_lookup_errno(&path, Some(error))),
        };
    if (directory || trailing_slash) && stat.mode.file_type != narf_filesystem::FileType::Dir {
        return Err(ENOTDIR);
    }
    Ok(LookedUpPath {
        path,
        stat,
        uid,
        gid,
    })
}

/// The namespace that following `raw` ends at, a link of `/proc/<pid>/ns`: as no
/// name leads to it, [`user_path_lookup`] does not find it. Errors are positive errnos.
#[cfg(feature = "container")]
pub(crate) fn namespace_at(
    task: u64,
    dirfd: i64,
    raw: &str,
) -> Result<Option<alloc::sync::Arc<dyn narf_filesystem::FileOps>>, i64> {
    let Ok(path) = walk_path_at(task, dirfd, raw) else {
        return Ok(None);
    };
    let proc_prefix = apply_chroot("/proc");
    let namespace = proc_namespace_fd_from_path(task, &path, &proc_prefix, PtraceCreds::Fs)?;
    Ok(namespace.map(|namespace| namespace as _))
}

/// `path_permission(&path, mask)` on a node [`user_path_lookup`] found:
/// mode bits plus the file's ACCESS ACL. Errors are POSITIVE errnos.
pub(crate) fn looked_up_permission(
    task: u64,
    found: &LookedUpPath,
    follow: bool,
    request: narf_filesystem::AccessRequest,
) -> Result<(), i64> {
    let is_dir = found.stat.mode.file_type == narf_filesystem::FileType::Dir;
    let check = |file: Option<&dyn narf_filesystem::FileOps>, perms, (uid, gid)| {
        node_permission(task, file, perms, uid, gid, is_dir, request)
    };
    let file = if is_dir {
        if let Some(dir) = resolve_dir_absolute(&found.path) {
            let permitted = || check(None, dir.dir_mode(), dir.dir_owners()).is_ok();
            return dir_inode_permission(&*dir, request.write, permitted).map_err(copy_fs_errno);
        }
        None
    } else {
        resolve_file_absolute_ext(&found.path, follow)
    };
    let owners = (found.uid, found.gid);
    check(file.as_deref(), found.stat.mode.perms, owners)
}

/// `path_permission(&file->f_path, mask)` on a file that is already found:
/// what [`looked_up_permission`] asks of a path. Errors are POSITIVE errnos.
pub(crate) fn open_file_permission(
    task: u64,
    file: &dyn narf_filesystem::FileOps,
    request: narf_filesystem::AccessRequest,
) -> Result<(), i64> {
    if file.as_dir().is_none() && file.admits_caller() {
        update_permission(file)?;
    }
    let mode = file.stat().mode;
    let (uid, gid) = file.owners();
    let is_dir = mode.file_type == narf_filesystem::FileType::Dir;
    node_permission(task, Some(file), mode.perms, uid, gid, is_dir, request)
}

/// The object that [`user_path_lookup`] found, as an open file of it would
/// hold it, and the superblock it is on: the two halves of a `struct path`.
/// Looked up in the mount namespace of the calling `task`; `None` if the path
/// leads nowhere any more.
pub(crate) fn looked_up_object(
    task: u64,
    found: &LookedUpPath,
    follow: bool,
) -> Option<(
    alloc::sync::Arc<dyn narf_filesystem::FileOps>,
    alloc::sync::Arc<narf_filesystem::SuperActive>,
)> {
    if let Some((file, opened)) = checked_path::open_file_at(&found.path) {
        return Some((file, opened.mount_reference()?));
    }
    let path = resolve_vfs_symlink_path(&found.path, found.path.follows(follow))?;
    let file: alloc::sync::Arc<dyn narf_filesystem::FileOps> =
        if found.stat.mode.file_type == narf_filesystem::FileType::Dir {
            alloc::sync::Arc::new(DirFdFile {
                dir: resolve_dir_absolute(&path)?,
            })
        } else {
            resolve_file_absolute_ext(&path, false)?
        };
    let (_mount_id, _is_root, superblock) = mount_namespace_of(task).map_or_else(
        || narf_filesystem::registry().mount_reference_at(&path),
        |ns| ns.mount_reference_at(&path),
    )?;
    Some((file, superblock))
}

/// Linux's `NAME_MAX` — the longest single pathname component.
const NAME_MAX: usize = 255;

/// Would looking `comp` up in the directory `dir` (a host-view absolute
/// path; "" is the root) fail with -ENAMETOOLONG?
///
/// There is no generic NAME_MAX test in `link_path_walk`; the errno comes
/// from the filesystem's `->lookup`: `simple_lookup` (tmpfs, devtmpfs,
/// debugfs), ext4, btrfs, xfs, kernfs (cgroup2) all open with
///
/// ```text
///     if (dentry->d_name.len > NAME_MAX) return ERR_PTR(-ENAMETOOLONG);
/// ```
///
/// while procfs and sysfs just miss, which is -ENOENT (observed on 6.18:
/// `stat /tmp/<300 x 'a'>` is ENAMETOOLONG, `stat /proc/<same>` and
/// `stat /sys/<same>` are ENOENT). Only called on the failure path.
fn name_too_long_in(dir: &str, comp: &str) -> bool {
    if comp.len() <= NAME_MAX {
        return false;
    }
    let dir = if dir.is_empty() { "/" } else { dir };
    !current_resolve_absolute(dir, |fs, _root, _rel| matches!(fs.name(), "proc" | "sysfs"))
        .unwrap_or(false)
}

/// `fs/namei.c::link_path_walk` walks the pathname AS WRITTEN, while NARF's
/// resolvers see it only after [`normalize_abs`] has collapsed `.`/`..` and
/// dropped a trailing slash. That loses three Linux errnos:
///
/// ```text
///     stat("file/")      -> ENOTDIR   (trailing slash = LOOKUP_DIRECTORY)
///     stat("file/.")     -> ENOTDIR   (a component follows a non-dir)
///     stat("file/../x")  -> ENOTDIR   (the ".." is walked FROM the file)
///     stat("nope/../x")  -> ENOENT    (…and from a name that is absent)
/// ```
///
/// Normalisation turned all four into questions about some other path, and
/// usually into success. This re-checks, in walk order, every prefix that a
/// `.`/`..` component or a trailing slash is applied to: each must resolve
/// (following links, as a non-final component always is) to a directory.
/// Components that survive normalisation are checked by the caller's own
/// resolution; the ones a `..` erases are covered here, because the prefix
/// checked before that `..` contains them.
///
/// `raw` is the caller's pathname before [`resolve_cwd_path`] (relative to
/// the cwd, or absolute — including a dirfd base already joined on). A plain
/// name costs nothing: only a `.`/`..` after a real component, or a trailing
/// slash, triggers a lookup.
///
/// Nothing on the way is checked here, so the caller's own walk, which follows a
/// final symlink too, has to come first.
pub(crate) fn literal_walk_check(task: u64, raw: &str) -> Result<(), i64> {
    if literal_dots_check(task, raw, PtraceCreds::Fs)? {
        literal_prefix_is_dir(task, raw, PtraceCreds::Fs)?;
    }
    Ok(())
}

/// [`literal_walk_check`] without the last step. Returns whether there is one:
/// the name ends in `/`, `/.` or `/..`, so that what it leads to has to be a
/// directory, reached by FOLLOWING any final symlink (which is how Linux treats
/// such a name even under `AT_SYMLINK_NOFOLLOW`).
fn literal_dots_check(task: u64, raw: &str, creds: PtraceCreds) -> Result<bool, i64> {
    let bytes = raw.as_bytes();
    let mut seen_named = false;
    let mut last_is_dot = false;
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'/' {
            i += 1;
            continue;
        }
        let start = i;
        while i < bytes.len() && bytes[i] != b'/' {
            i += 1;
        }
        let comp = &raw[start..i];
        last_is_dot = comp == "." || comp == "..";
        if last_is_dot {
            // The cwd / root anchor is a directory by construction; only a
            // prefix that names something needs looking at.
            if seen_named {
                literal_prefix_is_dir(task, &raw[..start], creds)?;
            }
        } else {
            seen_named = true;
        }
    }
    Ok(seen_named && (last_is_dot || raw.ends_with('/')))
}

fn literal_prefix_is_dir(task: u64, prefix: &str, creds: PtraceCreds) -> Result<(), i64> {
    let host = resolve_from_pin(task, prefix);
    // Expand links first, as chdir does: a symlink-to-directory is a valid
    // non-final component, and the per-fs file lookup does not always hand
    // a directory back as a node.
    let Ok((resolved, _)) = resolve_vfs_symlink_path_impl(&host, true, false, None, creds) else {
        return Err(ELOOP);
    };
    match stat_ino_path_dir_aware_ext(&resolved, true) {
        Ok((st, ..)) if st.mode.file_type == narf_filesystem::FileType::Dir => Ok(()),
        Ok(_) => Err(ENOTDIR),
        Err(error) => Err(path_lookup_errno(&resolved, Some(error))),
    }
}

/// Did resolving `path` fail specifically because of a symlink cycle?
///
/// Runs only from the failure classifier above, so the extra walk is never
/// paid by a lookup that succeeded. It deliberately re-resolves through the
/// same `resolve_async_ext` the stat path uses rather than re-deriving the
/// hop count here: a second implementation of the walk would be free to
/// disagree with the first about what counts as a hop, and then the errno
/// would depend on which one ran.
/// The failure (see [`narf_filesystem::FsError::stops_lookup`]) that
/// stops resolving `path`, if that is why it fails. Runs only from the
/// failure classifier, like [`path_symlink_loop`]; nothing a failed lookup
/// returned was cached, so this walk asks the filesystem again.
fn path_walk_failure(path: &str) -> Option<narf_filesystem::FsError> {
    current_resolve_absolute(path, |_fs, root, rel| {
        if rel.is_empty() {
            return None;
        }
        match poll_blocking(narf_filesystem::resolve_async_dentry_ext(root, rel, true)) {
            // PermissionDenied: a `/proc/<pid>` link that the caller may not
            // follow.
            Some(Err(error))
                if error.stops_lookup() || error == narf_filesystem::FsError::PermissionDenied =>
            {
                Some(error)
            }
            _ => None,
        }
    })
    .flatten()
}

fn path_symlink_loop(path: &str) -> bool {
    current_resolve_absolute(path, |_fs, root, rel| {
        // A mount root is a directory, never a symlink, so it cannot cycle.
        !rel.is_empty()
            && matches!(
                poll_blocking(narf_filesystem::resolve_async_dentry_ext(root, rel, true)),
                Some(Err(narf_filesystem::FsError::SymlinkLoop))
            )
    })
    .unwrap_or(false)
}

fn stat_ino_path_dir_aware(path: &str) -> Result<PathStat, narf_filesystem::FsError> {
    stat_ino_path_dir_aware_ext(path, true)
}

/// Like [`stat_ino_path_dir_aware`] but `follow_final` selects whether a
/// trailing symlink is followed. `lstat(2)` /
/// `fstatat(AT_SYMLINK_NOFOLLOW)` pass `false` so the returned stat
/// describes the symlink itself (S_IFLNK, st_size = target length)
/// rather than its target; plain `stat`/`fstatat` pass `true`.
/// Everything the Linux `struct stat` needs for one path, in one tuple:
/// `(stat, ino, rdev, uid, gid, inode attrs)`. The last field carries
/// `st_nlink`, `st_dev` and the atime/ctime that `narf_filesystem::Stat`
/// does not model; it is `Default` for a filesystem that tracks none of
/// them, and the stat path then reports what it always did.
type PathStat = (
    narf_filesystem::Stat,
    u64,
    u64,
    u32,
    u32,
    narf_filesystem::InodeAttrs,
);

/// The mount facts retained with an executable object. An unknown mount
/// ID remains distinct from absence of a retained executable landing.
type RetainedMountIdentity = (Option<u64>, bool);

/// What a path stat learns of the object it lands on besides the metadata.
#[derive(Default)]
struct StatLanding {
    /// The metadata is for a stat that asks for this, so a server is asked first
    /// where what is shown may be out of date ([`update_attributes`]).
    getattr: Option<StatRequest>,
    mount: Option<RetainedMountIdentity>,
    /// The filesystem does not admit the caller. The object is there all the
    /// same: only `vfs_getattr` asks this, not the lookup.
    refused: bool,
    /// What `vfs_getattr` failed with otherwise, after the lookup, as a positive
    /// errno.
    failed: Option<i64>,
}

/// On failure, the error the path's lookup failed with (Linux
/// `filename_lookup`'s): a walk that could not be carried out (EIO, EINTR,
/// ENOMEM) is returned as soon as it happens, without trying the path's
/// other shapes, and otherwise the first walk's error (`NotFound` when no
/// walk took place).
fn stat_ino_path_dir_aware_ext(
    path: &str,
    follow_final: bool,
) -> Result<PathStat, narf_filesystem::FsError> {
    stat_ino_path_dir_aware_depth(path, follow_final, 0, &mut StatLanding::default())
}

/// The lookup of `vfs_statx`: [`stat_ino_path_dir_aware_ext`], with what
/// `vfs_getattr` and `vfs_statx_path` then need to know.
fn stat_path_landing(
    path: &str,
    follow_final: bool,
    request: StatRequest,
) -> Result<(PathStat, StatLanding), narf_filesystem::FsError> {
    let mut landing = StatLanding {
        getattr: Some(request),
        ..Default::default()
    };
    let stat = stat_ino_path_dir_aware_depth(path, follow_final, 0, &mut landing)?;
    Ok((stat, landing))
}

/// [`stat_path_landing`] of a path that was walked: the link of a descriptor is
/// one in any procfs, wherever that is mounted. `request` as for
/// [`update_attributes`].
fn stat_walked(
    walked: &CheckedPath,
    follow_final: bool,
    request: StatRequest,
) -> Result<(PathStat, StatLanding), narf_filesystem::FsError> {
    let landing = walked
        .link_landing(PtraceCreds::Fs)
        .filter(|_| follow_final);
    match landing {
        Some(ProcFdLanding::Object(ops)) => {
            let mut landing = StatLanding {
                getattr: Some(request),
                ..Default::default()
            };
            let stat = stat_open_file(&*ops, &mut landing);
            Ok((stat, landing))
        }
        Some(ProcFdLanding::Refused) => Err(narf_filesystem::FsError::PermissionDenied),
        _ => stat_path_landing(walked, follow_final, request),
    }
}

/// The metadata of a file that a walk landed on.
fn stat_open_file(ops: &dyn narf_filesystem::FileOps, found: &mut StatLanding) -> PathStat {
    found.refused = !ops.admits_caller();
    if let Some(request) = found.getattr.filter(|_| !found.refused) {
        found.failed = update_attributes(ops, request).err().map(copy_fs_errno);
    }
    path_stat_of(ops)
}

/// `depth` bounds the two magic-link retries below. Each rewrites the path
/// once and the rewrite is idempotent, so one retry is always enough; the
/// counter is what makes that a property of the code rather than of the
/// expander, because a kernel stack has no room to be wrong about it.
fn stat_ino_path_dir_aware_depth(
    path: &str,
    follow_final: bool,
    depth: u8,
    found: &mut StatLanding,
) -> Result<PathStat, narf_filesystem::FsError> {
    const MAX_STAT_RETRY: u8 = 2;
    if let Some((ops, _)) = checked_path::open_file_at(path) {
        return Ok(stat_open_file(&*ops, found));
    }
    // A FOLLOWED proc-fd magic link lands on the descriptor's own file and
    // stops there (`proc_fd_link` -> `nd_jump_link`): describe that file, by
    // its name when it has one (without following it further — an
    // O_PATH|O_NOFOLLOW descriptor on a symlink describes the symlink), and
    // as the object itself when it has none. Walking the link instead
    // followed its readlink text, which for a pipe is `pipe:[ino]`: `stat`
    // of `/proc/self/fd/0`, of `/dev/fd/0` and of `/dev/stdin` with standard
    // input a pipe was ENOENT, which is what `install -Dm644 /dev/stdin
    // /boot/vmlinuz-linux` (mkinitcpio's install hook) died on.
    //
    // A checked path is where the walk ended, whatever it looks like.
    if follow_final && depth < MAX_STAT_RETRY && !checked_path::is_walked(path) {
        let task = current_task_id();
        let landing =
            visible_path_of(task, path).and_then(|visible| proc_fd_landing(task, visible));
        if let Some(landing) = landing {
            return match landing {
                ProcFdLanding::Path(host) => {
                    stat_ino_path_dir_aware_depth(&host, false, depth + 1, found)
                }
                ProcFdLanding::Object(ops) => Ok(stat_open_file(&*ops, found)),
                ProcFdLanding::Refused => Err(narf_filesystem::FsError::PermissionDenied),
            };
        }
    }
    // The first walk's error, if it failed.
    let mut first: Option<narf_filesystem::FsError> = None;
    let mut refused_link = false;
    let file = current_resolve_absolute(path, |fs, root, rel| {
        // Inspect the final inode before following its link text, as
        // namei's step_into/pick_link does. This is the ordinary file's
        // existing lookup, not a second path probe or a filename heuristic.
        let ops = if rel.is_empty() {
            fs.root_file()
        } else {
            poll_io_to_completion(narf_filesystem::resolve_async_dentry_nofollow(
                root.clone(),
                rel,
            ))
            .and_then(|result| result.map_err(|error| first = Some(error)).ok())
        }?;
        let stat = ops.stat();
        if follow_final && stat.mode.file_type == narf_filesystem::FileType::Symlink {
            if symlink_refused(current_resolve_scope().as_ref(), path) {
                first = Some(narf_filesystem::FsError::SymlinkLoop);
                refused_link = true;
                return None;
            }
            // proc_exe_link obtains mm->exe_file, then nd_jump_link installs
            // its path even after unlink/chroot. Validate the actual inode,
            // including a file-rooted bind mount under any name.
            match proc_exe_node_landing(current_task_id(), &*ops) {
                Ok(Some(target)) => {
                    if let Some(scope) = current_resolve_scope() {
                        let error = if scope.no_magiclinks {
                            Some(narf_filesystem::FsError::SymlinkLoop)
                        } else if scope.is_scoped()
                            || (scope.no_xdev && current_mount_id_at(path) != target.mount_id)
                        {
                            Some(narf_filesystem::FsError::CrossDevice)
                        } else {
                            None
                        };
                        if let Some(error) = error {
                            first = Some(error);
                            refused_link = true;
                            return None;
                        }
                    }
                    found.mount = Some((target.mount_id, target.mount_root));
                    return Some(stat_open_file(&*target.ops, found));
                }
                Err(error) => {
                    first = Some(error);
                    return None;
                }
                Ok(None) => {}
            }
            // The walk of a checked path followed what there was to follow.
            if checked_path::is_walked(path) {
                first = Some(narf_filesystem::FsError::NotFound);
                return None;
            }
            // An ordinary symlink keeps normal filesystem and mount-aware
            // follow behavior. A file-rooted link needs the latter below.
            if rel.is_empty() {
                return None;
            }
            return poll_io_to_completion(narf_filesystem::resolve_async_dentry_ext(
                root, rel, true,
            ))
            .and_then(|result| result.map_err(|error| first = Some(error)).ok())
            .map(|target| stat_open_file(&*target, found));
        }
        if checked_path::is_replaced(path, &ops) {
            first = Some(narf_filesystem::FsError::NotFound);
            return None;
        }
        Some(stat_open_file(&*ops, found))
    })
    .flatten();
    if let Some(file) = file {
        return Ok(file);
    }
    // The lookup could not be carried out: that is the answer, as it is
    // `filename_lookup`'s. Trying the path's other shapes now could only
    // turn it into a wrong ENOENT.
    if let Some(error) = first.filter(|error| {
        refused_link || error.stops_lookup() || *error == narf_filesystem::FsError::PermissionDenied
    }) {
        return Err(error);
    }
    // A retry's walk failure is the answer too; otherwise the first walk's
    // error stands.
    let retried = |result: Result<PathStat, narf_filesystem::FsError>| {
        result.map_err(|error| match first {
            Some(first)
                if !error.stops_lookup() && error != narf_filesystem::FsError::PermissionDenied =>
            {
                first
            }
            _ => error,
        })
    };
    // A FOLLOWED `/proc/<pid>/{root,cwd,exe}` resolves to its target, exactly
    // as `open(2)` does — `stat("/proc/self/root")` must describe the task's
    // root directory, not fail. The walk above cannot reach an absolute target
    // that leaves procfs (see `proc_task_link_target`), so retry at the task's
    // root. Failure path only: a path that already resolved never reaches here.
    if follow_final {
        let probe = if path.len() > 1 {
            path.trim_end_matches('/')
        } else {
            path
        };
        if let Some(target) = proc_task_link_target(current_task_id(), probe) {
            let host = apply_chroot(&target);
            if host != probe && depth < MAX_STAT_RETRY {
                return retried(stat_ino_path_dir_aware_depth(&host, true, depth + 1, found));
            }
        }
    }
    if let Some(dir) = resolve_dir_absolute(path) {
        found.refused = !dir.admits_caller();
        if let Some(request) = found.getattr.filter(|_| !found.refused) {
            if dir.dir_attrs_due(request.mask, request.sync) {
                found.failed = refresh_dir_mode(&*dir).err().map(copy_fs_errno);
            }
        }
        let (uid, gid) = dir.dir_owners();
        let attrs = dir.inode_attrs();
        // A directory has a real mtime on any filesystem that tracks one;
        // reporting 0 made every directory look like the epoch to `ls -l`,
        // `make` and `rsync`.
        let dir_mtime = dir.dir_mtime_ns();
        // Report the directory's real (chmod-settable) mode, not a
        // hardcoded 0o777 — dbus/systemd reject XDG_RUNTIME_DIR unless
        // it is not group/other-writable, so `chmod 0700` must show.
        // Thread the directory's real inode (0 for filesystems with no
        // stable id) so a dir is distinguishable from its parent —
        // systemd's rm_rf root-guard aborts ("Attempted to remove entire
        // root file system") when a dir and its parent share st_ino.
        return Ok((
            narf_filesystem::Stat {
                size: 0,
                blocks: 0,
                mode: narf_filesystem::Mode {
                    file_type: narf_filesystem::FileType::Dir,
                    perms: dir.dir_mode(),
                },
                mtime_cycles: narf_filesystem::wall_ns_to_cycles(dir_mtime),
            },
            dir.ino(),
            0,
            uid,
            gid,
            attrs,
        ));
    }
    // A path that is an ancestor of a mount point (e.g. /sys/fs when
    // /sys/fs/cgroup is mounted) has no real node in the underlying fs but
    // is logically a directory — synthesize an S_IFDIR stat so it agrees
    // with mkdir's EEXIST (see `path_is_mount_ancestor`). A path-derived
    // pseudo-inode keeps it distinct from its parent (rm_rf root-guard).
    if path_is_mount_ancestor(path) {
        let mut ino: u64 = 0xcabb_a6e0_0000_0000;
        for b in path.trim_end_matches('/').bytes() {
            ino = ino.wrapping_mul(1099511628211).wrapping_add(b as u64);
        }
        return Ok((
            narf_filesystem::Stat {
                size: 0,
                blocks: 0,
                mode: narf_filesystem::Mode {
                    file_type: narf_filesystem::FileType::Dir,
                    perms: 0o755,
                },
                mtime_cycles: 0,
            },
            ino,
            0,
            0,
            0,
            narf_filesystem::InodeAttrs::default(),
        ));
    }
    // A symlink whose target leaves its own filesystem needs the VFS-wide
    // resolver, which crosses mounts; `resolve_async_dentry_ext` restarts an
    // absolute target at the OWNING filesystem's mount root. `open(2)` already
    // expands the path that way before its lookup, so a path it could open and
    // a path `stat(2)` could describe had diverged: `/dev/fd/0`, `/dev/stdin`
    // and friends are devtmpfs symlinks into procfs, and `ls -l` on one
    // reported ENOENT.
    //
    // Last resort, after every other shape has been tried, so a path that
    // resolves today never pays for it. `follow_final` is threaded through,
    // which keeps `lstat` describing the final link itself while still
    // expanding the intermediate components the walk has to cross.
    if depth < MAX_STAT_RETRY && !checked_path::is_walked(path) {
        let creds = PtraceCreds::Fs;
        let expanded = match resolve_vfs_symlink_path_impl(path, follow_final, true, None, creds) {
            Ok((expanded, _)) => Some(expanded),
            // A real proc exe reached through an ordinary alias still owes
            // the target access check; never turn that refusal into ENOENT.
            Err(crate::errno::wire::EACCES) => {
                return Err(narf_filesystem::FsError::PermissionDenied);
            }
            _ => None,
        };
        if let Some(expanded) = expanded {
            if expanded != path {
                // The expansion deliberately stops AT a proc-fd magic link
                // rather than following its readlink text, because that text
                // describes the object and for an anonymous descriptor names
                // nothing. `/dev/fd/0` is a devtmpfs symlink into procfs, so
                // `[ -e /dev/fd/0 ]` expands to `/proc/self/fd/0`; the retry
                // lands on the descriptor's file (see the top of this
                // function), as `open` does.
                return retried(stat_ino_path_dir_aware_depth(
                    &expanded,
                    follow_final,
                    depth + 1,
                    found,
                ));
            }
        }
    }
    Err(first.unwrap_or(narf_filesystem::FsError::NotFound))
}

/// `FileOps` backing an open *directory* fd (from `open(path,
/// O_DIRECTORY)` or opening a path that resolves to a directory).
/// Read/write fail; `stat` reports a directory so `fstat(2)` sees
/// `S_IFDIR`; `as_dir` hands the `DirOps` to `getdents64(2)`. The read
/// cursor lives in the fd's `offset` field.
struct DirFdFile {
    dir: alloc::sync::Arc<dyn narf_filesystem::DirOps>,
}

/// The directory `dir` as an open file of it.
pub(crate) fn directory_file(
    dir: alloc::sync::Arc<dyn narf_filesystem::DirOps>,
) -> alloc::sync::Arc<dyn narf_filesystem::FileOps> {
    alloc::sync::Arc::new(DirFdFile { dir })
}

impl narf_filesystem::FileOps for DirFdFile {
    fn admits_caller(&self) -> bool {
        self.dir.admits_caller()
    }

    fn positioned(&self) -> bool {
        self.dir.positioned()
    }

    fn ino(&self) -> u64 {
        // Forward the backing directory's real inode so fstat(2) on an
        // open dir fd matches a path-based stat of the same directory —
        // and stays distinct from the parent (systemd's rm_rf root-guard).
        self.dir.ino()
    }

    fn inode_key(&self) -> narf_filesystem::InodeKey {
        self.dir.inode_key()
    }

    fn inode_attrs(&self) -> narf_filesystem::InodeAttrs {
        // `st_dev` (and nlink/atime/ctime) too: `(st_dev, st_ino)` names
        // the inode, and a path stat of the directory reports the
        // DirOps' attrs. Dropping them made `fstat(open("/tmp"))` report
        // st_dev 0 while `stat("/tmp")` reported the tmpfs superblock, so
        // the same directory looked like two different files.
        self.dir.inode_attrs()
    }

    fn read<'a>(
        &'a self,
        _offset: u64,
        _buf: &'a mut [u8],
    ) -> narf_filesystem::FsFuture<'a, usize> {
        // EISDIR — a directory fd can't be read(2), only getdents64'd.
        alloc::boxed::Box::pin(async move { Err(narf_filesystem::FsError::InvalidPath) })
    }
    fn write<'a>(&'a self, _offset: u64, _buf: &'a [u8]) -> narf_filesystem::FsFuture<'a, usize> {
        alloc::boxed::Box::pin(async move { Err(narf_filesystem::FsError::InvalidPath) })
    }
    fn stat(&self) -> narf_filesystem::Stat {
        // Report the directory's real (chmod-settable) mode. A hardcoded
        // 0o777 made dbus/systemd reject XDG_RUNTIME_DIR as group/other-
        // writable even after `chmod 0700`.
        narf_filesystem::Stat {
            size: 0,
            blocks: 0,
            mode: narf_filesystem::Mode {
                file_type: narf_filesystem::FileType::Dir,
                perms: self.dir.dir_mode(),
            },
            // The same mtime a path stat reports (`stat_ino_path_dir_aware_ext`).
            mtime_cycles: narf_filesystem::wall_ns_to_cycles(self.dir.dir_mtime_ns()),
        }
    }
    fn owners(&self) -> (u32, u32) {
        self.dir.dir_owners()
    }
    fn inode_flags(&self) -> u32 {
        self.dir.dir_inode_flags()
    }
    fn fileattr_get<'a>(
        &'a self,
        fsx: bool,
    ) -> narf_filesystem::FsFuture<'a, narf_filesystem::FileAttr> {
        self.dir.dir_fileattr_get(fsx)
    }
    fn fileattr_set<'a>(
        &'a self,
        attr: narf_filesystem::FileAttr,
    ) -> narf_filesystem::FsFuture<'a, ()> {
        self.dir.dir_fileattr_set(attr)
    }
    fn set_owners<'a>(&'a self, uid: u32, gid: u32) -> narf_filesystem::FsFuture<'a, ()> {
        self.dir.set_dir_owners_async(uid, gid)
    }
    fn set_perms<'a>(&'a self, perms: u16) -> narf_filesystem::FsFuture<'a, ()> {
        self.dir.set_dir_mode_async(perms)
    }
    fn set_times_async<'a>(
        &'a self,
        atime_ns: Option<narf_filesystem::WallNs>,
        mtime_ns: Option<narf_filesystem::WallNs>,
    ) -> narf_filesystem::FsFuture<'a, ()> {
        self.dir.set_dir_times_async(atime_ns, mtime_ns)
    }
    fn set_new_times<'a>(
        &'a self,
        times: narf_filesystem::NewTimes,
    ) -> narf_filesystem::FsFuture<'a, ()> {
        self.dir.set_new_dir_times(times)
    }
    fn attrs_due(&self, mask: u32, sync: narf_filesystem::StatSync) -> bool {
        self.dir.dir_attrs_due(mask, sync)
    }
    fn refresh_attrs<'a>(&'a self) -> narf_filesystem::FsFuture<'a, ()> {
        self.dir.refresh_mode()
    }
    fn allow_utime(&self) -> u16 {
        self.dir.dir_allow_utime()
    }
    fn as_dir(&self) -> Option<alloc::sync::Arc<dyn narf_filesystem::DirOps>> {
        Some(self.dir.clone())
    }
    fn fsync<'a>(&'a self, data_only: bool) -> narf_filesystem::FsFuture<'a, ()> {
        self.dir.fsync(data_only)
    }
    fn syncfs<'a>(&'a self) -> narf_filesystem::FsFuture<'a, ()> {
        self.dir.syncfs()
    }
    fn ioctl_async<'a>(
        &'a self,
        cmd: u32,
        arg: u64,
        input: &'a [u8],
        out_size: usize,
    ) -> narf_filesystem::FsFuture<'a, narf_filesystem::FsIoctlReply> {
        self.dir.ioctl_async_scoped(cmd, arg, input, out_size)
    }
    fn ioctl_domain(&self) -> narf_lib::id::DomainId {
        self.dir.ioctl_domain()
    }
    fn ioctl_user<'a>(
        &'a self,
        cmd: u32,
        arg: u64,
        context: &'a dyn narf_filesystem::IoctlContext,
    ) -> narf_filesystem::FsFuture<'a, u64> {
        self.dir.ioctl_user_scoped(cmd, arg, context)
    }
    /// A directory fd has no readable/writable stream (read/write are
    /// EISDIR; enumeration is getdents64). Report NOT ready so a poll/epoll
    /// consumer never spuriously wakes on it — the always-ready FileOps
    /// default made dbus-daemon busy-spin on an epoll'd service directory.
    fn poll_readiness(&self) -> u32 {
        0
    }
}

/// One successful open of `/dev/tty`. Linux keeps the 5:0 device-node
/// identity while dispatching operations to the caller's current controlling
/// terminal. The wrapper preserves that path metadata and forwards tty I/O,
/// readiness, and job-control state to the selected console or PTY slave.
struct CurrentTtyFile {
    inner: alloc::sync::Arc<dyn narf_filesystem::FileOps>,
    inode: u64,
}

impl narf_filesystem::FileOps for CurrentTtyFile {
    fn read<'a>(&'a self, offset: u64, buf: &'a mut [u8]) -> narf_filesystem::FsFuture<'a, usize> {
        self.inner.read(offset, buf)
    }

    fn read_with_options<'a>(
        &'a self,
        offset: u64,
        buf: &'a mut [u8],
        options: narf_filesystem::ReadOptions,
    ) -> narf_filesystem::FsFuture<'a, usize> {
        self.inner.read_with_options(offset, buf, options)
    }

    fn write<'a>(&'a self, offset: u64, buf: &'a [u8]) -> narf_filesystem::FsFuture<'a, usize> {
        self.inner.write(offset, buf)
    }

    fn stat(&self) -> narf_filesystem::Stat {
        narf_filesystem::Stat {
            size: 0,
            blocks: 0,
            mode: narf_filesystem::Mode {
                file_type: narf_filesystem::FileType::Special,
                perms: 0o666,
            },
            mtime_cycles: 0,
        }
    }

    fn ino(&self) -> u64 {
        self.inode
    }

    fn rdev(&self) -> u64 {
        // Linux alternate TTY device `/dev/tty`.
        (5 << 8) as u64
    }

    fn ioctl(&self, cmd: u32, arg: usize) -> Result<u64, narf_filesystem::FsError> {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(self.inner.ioctl_domain());
        self.inner.ioctl(cmd, arg)
    }

    fn ioctl_domain(&self) -> narf_lib::id::DomainId {
        self.inner.ioctl_domain()
    }
    fn ioctl_user<'a>(
        &'a self,
        cmd: u32,
        arg: u64,
        context: &'a dyn narf_filesystem::IoctlContext,
    ) -> narf_filesystem::FsFuture<'a, u64> {
        self.inner.ioctl_user_scoped(cmd, arg, context)
    }

    fn poll_readiness(&self) -> u32 {
        self.inner.poll_readiness()
    }

    fn poll_readiness_at(&self, offset: u64) -> u32 {
        self.inner.poll_readiness_at(offset)
    }

    fn poll_readiness_for(&self, offset: u64, interest: u32) -> u32 {
        self.inner.poll_readiness_for(offset, interest)
    }

    fn acknowledge_poll_readiness(&self, readiness: u32) -> u32 {
        self.inner.acknowledge_poll_readiness(readiness)
    }

    fn tty_id(&self) -> Option<u32> {
        self.inner.tty_id()
    }

    fn tty_fg_pgrp(&self) -> Option<u64> {
        self.inner.tty_fg_pgrp()
    }

    fn tty_tostop(&self) -> bool {
        self.inner.tty_tostop()
    }

    fn write_should_block(&self) -> bool {
        self.inner.write_should_block()
    }

    fn is_stream(&self) -> bool {
        self.inner.is_stream()
    }

    fn block_on_input(&self) -> bool {
        self.inner.block_on_input()
    }

    fn nonblock_read_eagain(&self) -> bool {
        self.inner.nonblock_read_eagain()
    }

    // Everything below is the terminal's behaviour, not the /dev/tty node's
    // metadata, so it must come from the terminal itself. Linux's /dev/tty
    // open (`tty_open` → `tty_open_current_tty`) hands back a struct file on
    // the controlling tty's own tty_struct: its reads block and wake, it is
    // pollable, and TIOCSPGRP / TIOCSCTTY act on that terminal. Without these
    // a blocking read had no readiness source to park on and failed EAGAIN
    // (sudo / su password prompts).

    fn with_readiness(&self, f: &mut dyn FnMut(&narf_lib::readiness::Readiness)) -> bool {
        self.inner.with_readiness(f)
    }

    fn readiness_notifies(&self) -> bool {
        self.inner.readiness_notifies()
    }

    fn poll_requires_rescan(&self) -> bool {
        self.inner.poll_requires_rescan()
    }

    fn arm_readiness(
        &self,
        task_id: u64,
        interest: u32,
        waker: &core::task::Waker,
    ) -> Option<core::task::Poll<u32>> {
        self.inner.arm_readiness(task_id, interest, waker)
    }

    fn arm_readiness_exclusive(
        &self,
        task_id: u64,
        interest: u32,
        waker: &core::task::Waker,
    ) -> Option<core::task::Poll<u32>> {
        self.inner.arm_readiness_exclusive(task_id, interest, waker)
    }

    fn arm_readiness_persistent(
        &self,
        id: u64,
        interest: u32,
        waker: &core::task::Waker,
    ) -> Option<u32> {
        self.inner.arm_readiness_persistent(id, interest, waker)
    }

    fn arm_readiness_persistent_exclusive(
        &self,
        id: u64,
        interest: u32,
        waker: &core::task::Waker,
    ) -> Option<u32> {
        self.inner
            .arm_readiness_persistent_exclusive(id, interest, waker)
    }

    fn disarm_readiness(&self, task_id: u64) -> bool {
        self.inner.disarm_readiness(task_id)
    }

    fn can_poll(&self) -> bool {
        self.inner.can_poll()
    }

    fn poll_deadline(&self) -> Option<u64> {
        self.inner.poll_deadline()
    }

    fn ioctl_async<'a>(
        &'a self,
        cmd: u32,
        arg: u64,
        input: &'a [u8],
        out_size: usize,
    ) -> narf_filesystem::FsFuture<'a, narf_filesystem::FsIoctlReply> {
        self.inner.ioctl_async_scoped(cmd, arg, input, out_size)
    }

    fn flush<'a>(&'a self, lock_owner: u64) -> narf_filesystem::FsFuture<'a, ()> {
        self.inner.flush(lock_owner)
    }

    fn has_flush(&self) -> bool {
        self.inner.has_flush()
    }

    fn tty_session(&self) -> Option<u64> {
        self.inner.tty_session()
    }

    fn set_tty_fg_pgrp(&self, pgrp: u64) -> bool {
        self.inner.set_tty_fg_pgrp(pgrp)
    }

    fn tty_write_lock(&self) -> Option<narf_filesystem::devfs_pty::PtyWriter<'_>> {
        self.inner.tty_write_lock()
    }

    fn tty_redirect(&self) -> Option<Arc<dyn narf_filesystem::FileOps>> {
        self.inner.tty_redirect()
    }

    fn tty_hung_up(&self) -> bool {
        self.inner.tty_hung_up()
    }

    fn tty_acquire_controlling(
        &self,
        arg: usize,
        readable: bool,
    ) -> Result<bool, narf_filesystem::FsError> {
        self.inner.tty_acquire_controlling(arg, readable)
    }
}

/// Test-only: install a directory fd for `path` in `task`'s fd table
/// and return it. Mirrors `sys_open`'s directory-fd fallback without
/// going through the open syscall (whose native-vs-linux ABI differs by
/// build feature). Returns `None` if `path` is not a directory or the
/// fd table is unavailable.
#[doc(hidden)]
pub fn __test_open_dir_fd(task: u64, path: &str) -> Option<u32> {
    let dirops = resolve_dir_absolute(path)?;
    fd::install(
        task,
        crate::fd::FdEntry {
            ops: alloc::sync::Arc::new(DirFdFile { dir: dirops }),
            offset: 0,
            flags: 0,
            status_flags: 0,
        },
    )
}

// ── Brk — per-task heap break ──────────────────────────────────────
//
// POSIX `brk(2)` shape: arg0 carries the requested new break, or 0
// to query. The per-task break starts at a fixed default well above
// the mmap cursor (`MMAP_CURSOR` starts at 0x4080..) and below the
// user stack (`DEFAULT_USER_STACK_BASE = 0x7FFF_FFFC_0000`). Growing
// the heap allocates frames + maps them R+W. Shrinking walks the
// per-grow Region list and calls `unmap_region` on every Region whose
// base falls in [new_break_aligned, cur_aligned) — the PTE walk inside
// `unmap_region` frees each physical page back to the allocator, so a
// task that drops back to its base on `brk(0)` doesn't leak pages
// until exit. Regions that straddle `new_break` are left intact
// (partial unmap would need a region-split primitive). POSIX brk's
// failure contract is "return the unchanged break", so allocation /
// mapping failure is silent: we just hand back the current value.
// Reference: Linux `mm/mmap.c:do_munmap` does the same "find the
// VMAs covered by the range and unmap them" walk; the partial-VMA
// case there is handled by `__split_vma` which NARF will add when a
// real workload demands it.

/// Default per-task heap base. Lives in the gap between the program image
/// (`PROGRAM_DYN_BASE = 0x0000_0080_…`) and the interpreter bias
/// (`INTERP_BIAS = 0x0000_4000_…`), and grows UP toward `BRK_ARENA_TOP`.
///
/// INVARIANT (load-bearing): the brk arena `[BRK_DEFAULT_BASE, BRK_ARENA_TOP)`
/// is DISJOINT from the anonymous mmap window
/// `[MMAP_CURSOR_BASE, MMAP_WINDOW_TOP) = [0x4080_…, 0x7F00_…)`. When brk
/// overlapped that window (the old base `0x0000_5000_…` sat inside it), a
/// `brk` grow dragged the shared `mmap_cursor` up to the heap top, so a
/// subsequent anonymous `mmap` (e.g. glibc's per-child `posix_spawn` stack)
/// was handed a VA just above the heap; its region collided with / was never
/// registered against the brk arena, and the cloned child faulted on a stack
/// with no VMA (unserviceable #PF → SIGSEGV). Keeping the arenas disjoint is
/// what Linux does (brk follows the executable, never inside the mmap region).
/// Must also stay clear of `crate::vdso::VDSO_MAP_BASE`.
const BRK_DEFAULT_BASE: u64 = 0x0000_1000_0000_0000;
/// Hard ceiling for brk growth — keeps the heap below the interpreter bias so
/// the arena can never climb into the interpreter or the mmap window.
const BRK_ARENA_TOP: u64 = 0x0000_4000_0000_0000;
const _: () = assert!(BRK_DEFAULT_BASE != crate::vdso::VDSO_MAP_BASE);
const _: () = assert!(BRK_DEFAULT_BASE < BRK_ARENA_TOP);
// The whole arena must sit below the anon mmap window so brk and mmap can
// never alias (the bug this base was moved to fix).
const _: () = assert!(BRK_ARENA_TOP <= narf_memory::AddressSpace::MMAP_CURSOR_BASE);

// The program break is ADDRESS-SPACE state (`AddressSpace::brk_top`), not a
// per-task registry: CLONE_VM threads share it and a real fork inherits it in
// `clone_for_fork`. It used to live in a per-task `BRK_TABLE`, which let a fresh
// worker thread answer `brk(0)` with the arena base and poison glibc's
// process-global `__curbrk` — see `sys_brk::brk_core`.

// ── execve — re-image the current task ─────────────────────────────
//
// POSIX execve(2) replaces the calling task's executable image
// (text + data + heap + stack) with a freshly-loaded program
// while preserving the task id, fd table, brk top, sigaction
// table, and other per-pid bookkeeping. NARF's wire shape is
// six args:
//
//   arg0 = elf bytes pointer (user vaddr)
//   arg1 = elf bytes length
//   arg2 = argv pack pointer (user vaddr) — concatenated
//          NUL-separated strings, terminated by an extra NUL
//   arg3 = argv pack length
//   arg4 = envp pack pointer (same shape)
//   arg5 = envp pack length
//
// The user-side libc shim is responsible for opening the program
// file, reading the bytes into a buffer, and packing argv/envp
// into the wire format — the syscall path doesn't open files
// because the kernel-side VFS surface is async and the syscall
// handler can't safely block_on (it runs from inside the
// executor's poll body for the calling task).
//
// Implementation flow:
//   1. Validate args (non-null pointers, sane lengths).
//   2. Copy ELF bytes from user memory into a kernel-owned Vec
//      (the user buffer is about to be unmapped when we activate
//      the new AS — must capture before that point).
//   3. Parse argv + envp from packs into kernel-owned Vec<String>.
//   4. Call `load_user_process_with(elf, argv, envp, &[])` which
//      builds a fresh AddressSpace, materialises page tables,
//      lays out the SysV startup contract on the stack, and
//      returns a UserProcess.
//   5. Replace the scheduler slot's `addr_space` so future polls
//      activate the new AS.
//   6. Box an ExecRequest carrying the new AS + entry + stack;
//      publish via `ctx.pending_exec`.
//   7. Set `exit_reason = EXIT_REASON_EXECVE`.
//   8. Save user state (the polling routine reads it but the
//      EXECVE branch ignores the saved RIP — the new image
//      starts at its own entry).
//   9. Call the EXECVE hook → longjmps into the polling
//      routine. The polling routine sees EXIT_REASON_EXECVE,
//      consumes pending_exec, swaps the future's UserProcess,
//      and re-polls. The next iteration enters user mode at
//      the new entry with a fresh GPR file and zeroed RFLAGS.
//
// POSIX preserve list (unchanged across execve): pid, ppid,
// fd table (close-on-exec scrubbing is a future refinement),
// brk top, working directory, sigaction handlers (SIG_IGN +
// SIG_DFL stay as-is; user-installed handlers reset to SIG_DFL
// per POSIX §8.5.4 — we don't enforce that yet, future fix).

/// How much of an exec image is read before anything decides what it is: a
/// `#!` line, or an ELF header. Linux fills `bprm->buf` with exactly this much
/// (`BINPRM_BUF_SIZE`, fs/exec.c) before consulting a binfmt handler.
pub(crate) const EXEC_PREFIX_BYTES: usize = 256;

/// What opening an exec image yields: the sniffing prefix, the resolved file,
/// the file's size at open time, its resolved host path for mount policy, and
/// the open file, on the mount selected together with it, which keeps the file
/// from being written to.
type ExecOpen = (
    alloc::vec::Vec<u8>,
    alloc::sync::Arc<dyn narf_filesystem::FileOps>,
    u64,
    alloc::string::String,
    crate::proc_identity::ExecutableFile,
);

/// The image an `execve` is loading, as something the ELF loader can READ from
/// rather than a buffer it must be handed whole.
///
/// `execve` used to read the entire binary into a `Vec` — tens of MiB for a
/// browser or a Qt application — purely so the loader could index it. With
/// demand paging most of those bytes are never touched again: the loader wants
/// the header, the program headers, the dynamic tables, and the file bytes of
/// whichever segments are copied eagerly. Reading through the file supplies
/// exactly those. Linux never reads the image whole either; `load_elf_phdrs`
/// reads the phdr table and `elf_map` mmaps the rest.
pub(crate) struct ExecOverride {
    pub source: ExecSource,
    pub file: crate::proc_identity::ExecutableFile,
}

pub enum ExecSource {
    /// An image already copied from an fd that is on no mount (a memfd). The
    /// proc executable identity independently retains that source object.
    Mem(alloc::vec::Vec<u8>),
    /// A filesystem binary, read on demand through its `FileOps`.
    File {
        ops: alloc::sync::Arc<dyn narf_filesystem::FileOps>,
        /// Size at open time. The loader bounds every read against it, so a
        /// file truncated under us short-reads into `ImageReadFailed` rather
        /// than silently parsing zeros.
        size: u64,
    },
}

impl core::fmt::Debug for ExecSource {
    /// `FileOps` is a trait object with no `Debug` bound, so report the shape
    /// and size rather than the contents — and the contents are an executable
    /// image, which no diagnostic wants inline.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            ExecSource::Mem(bytes) => f
                .debug_struct("ExecSource::Mem")
                .field("len", &bytes.len())
                .finish(),
            ExecSource::File { size, .. } => f
                .debug_struct("ExecSource::File")
                .field("size", size)
                .finish(),
        }
    }
}

impl crate::elf::ExecBytes for ExecSource {
    fn size(&self) -> u64 {
        match self {
            ExecSource::Mem(bytes) => bytes.len() as u64,
            ExecSource::File { size, .. } => *size,
        }
    }

    fn read_exact_at(&self, off: u64, dst: &mut [u8]) -> Result<(), crate::elf::ElfError> {
        match self {
            ExecSource::Mem(bytes) => crate::elf::ExecBytes::read_exact_at(&bytes[..], off, dst),
            ExecSource::File { ops, size } => {
                let end = off
                    .checked_add(dst.len() as u64)
                    .ok_or(crate::elf::ElfError::TooShort)?;
                if end > *size {
                    return Err(crate::elf::ElfError::TooShort);
                }
                let epoch = crate::mapped_file::read_epoch();
                let mut done = 0usize;
                while done < dst.len() {
                    // `poll_io_to_completion`'s patience, not the budget-capped
                    // `poll_blocking`, for the same reason the old whole-image
                    // read used it: overrunning a healthy read under concurrent
                    // block I/O surfaced as execve(2) = EIO. Killable, as
                    // Linux's `kernel_read` is: a killed exec stops here (the
                    // task dies on its way out), and the read, which may have a
                    // virtio-blk request DMA-ing into a pooled scratch buffer,
                    // finishes in the background into its own buffer.
                    match crate::killable_wait::read_into(ops, off + done as u64, &mut dst[done..])
                    {
                        // A read that stops short of a range inside the file
                        // means the file changed under us or the device is
                        // lying; either way the caller must not get zeros.
                        Ok(Some(Ok(0))) => return Err(crate::elf::ElfError::ImageReadFailed),
                        Ok(Some(Ok(n))) => done += n,
                        _ => return Err(crate::elf::ElfError::ImageReadFailed),
                    }
                }
                // The image as a mapping of the file shows it: a linker
                // that wrote its output through `MAP_SHARED` and exited may
                // not have been written back yet.
                crate::mapped_file::overlay_dirty(ops, off, dst, epoch);
                Ok(())
            }
        }
    }
}

/// `AT_SYMLINK_NOFOLLOW` and `AT_EXECVE_CHECK` of `execveat`.
const AT_EXEC_NOFOLLOW: u64 = 0x100;
const AT_EXECVE_CHECK: u64 = 0x10000;

/// Whether `walked`, whose final link was not followed, names a symlink, one of
/// procfs too. Apart, for the sake of the stack.
#[inline(never)]
fn names_a_symlink(walked: &CheckedPath) -> bool {
    let link = narf_filesystem::FileType::Symlink;
    stat_ino_path_dir_aware_ext(walked, false).is_ok_and(|(stat, ..)| stat.mode.file_type == link)
}

/// Shared execve body: `path_owned` is the already-resolved (kernel-side)
/// pathname of the image; `argv_uptr`/`envp_uptr` are the user vectors.
/// `image_override`, when `Some`, supplies the ELF image directly (skipping
/// path resolution + shebang) — used by `execveat(fd,"",AT_EMPTY_PATH)` on a
/// pathless fd (a memfd; systemd fexecve's its sd-executor from a sealed
/// memfd copy). `path_owned` is then just a label.
/// `start` is where the walk of `path_owned` starts.
/// `flags` are those of `execveat`. With `AT_EXECVE_CHECK` (`bprm->is_check`)
/// the answer is whether the caller may execute the file, 0 or the errno, and
/// nothing is executed. What the file holds is not looked at. With
/// `AT_SYMLINK_NOFOLLOW` the path may not name a symlink.
/// `sys_execve` (path from user) and `sys_execveat` (dirfd/AT_EMPTY_PATH)
/// funnel through here.
fn do_execve_resolved(
    ctx: &mut dyn TrapContext,
    mut path_owned: alloc::string::String,
    start: WalkStart,
    argv_uptr: u64,
    envp_uptr: u64,
    mut image_override: Option<ExecOverride>,
    flags: u64,
) {
    let check = flags & AT_EXECVE_CHECK != 0;
    // `fs/exec.c::do_execveat_common`, before the binary is even opened:
    //
    //     if ((current->flags & PF_NPROC_EXCEEDED) &&
    //         is_rlimit_overlimit(current_ucounts(), UCOUNT_RLIMIT_NPROC,
    //                             rlimit(RLIMIT_NPROC)))
    //             return -EAGAIN;
    //
    // This is where a set*uid() that landed on an over-quota uid finally
    // fails. Both execve and execveat funnel through here, which is the
    // same consolidation Linux relies on.
    if nproc_exceeded_blocks_exec(current_task_id()) {
        ctx.set_return(errno_ret(EAGAIN));
        return;
    }

    // The name exactly as the caller spelled it. `do_execveat_common` copies
    // `bprm->filename` to the new stack as-is and points `AT_EXECFN` at that
    // copy (`bprm->exec`), and `binfmt_script` hands the same string to the
    // interpreter as its script argument — a relative `./prog` stays
    // `./prog` in both, it is never rewritten to an absolute path.
    let exec_name = path_owned.clone();
    let filename = crate::task_events::exec_name(&exec_name);

    // `fs/exec.c::do_open_execat` opens the image with
    // `do_file_open(fd, name, ...)`, and for execve that fd is AT_FDCWD: a
    // relative name walks from `current->fs->pwd`, exactly as
    // `openat(AT_FDCWD, ...)` does. This body used to hand a relative name
    // straight to the absolute-path resolver, which has no cwd and looked it
    // up beneath "/" instead — `cd /tmp; ./prog` was ENOENT ("required file
    // not found") while `/tmp/prog` ran. Join it onto the cwd the same way
    // the open path does (`resolve_cwd_path_user`; the chroot prefix is
    // applied once, at lookup), so every later step — the magic-link checks,
    // the noexec test, the lookup, `/proc/<pid>/exe` — sees one absolute
    // name in the caller's view. A HOST_ANCHORED name from execveat is
    // already absolute on the host side and an `image_override` has no name
    // to resolve.
    //
    // The walk is literal first (`link_path_walk`): `prog/../prog` is
    // ENOTDIR and `missing/../prog` ENOENT, though both normalise to a name
    // that exists. Linux opens the file before it counts argv, so these
    // errnos come ahead of an argv/envp EFAULT.
    let mut opened = None;
    if image_override.is_none() {
        let task = current_task_id();
        let anchored = path_owned.starts_with(HOST_ANCHORED);
        let walked = if anchored {
            walk_path(task, &path_owned, start).map(|walked| (walked, false))
        } else {
            walk_literal_path(task, &path_owned, start, PtraceCreds::Fs)
        };
        let mut walked = match walked {
            Ok((walked, false)) => walked,
            // A named final slash/dot/dotdot was walked as a directory.
            // Do not normalize that proof away and reopen it as a file.
            Ok((_, true)) => {
                ctx.set_return(errno_ret(EACCES));
                return;
            }
            Err(errno) => {
                ctx.set_return(SyscallReturn::ok(errno as u64));
                return;
            }
        };
        if !anchored && !path_owned.starts_with('/') {
            path_owned = resolve_from_pin_user(task, &path_owned);
        }
        // `do_open_execat` walks without LOOKUP_FOLLOW, and `may_open` refuses
        // the link that the walk ends at, one of procfs too.
        if flags & AT_EXEC_NOFOLLOW != 0 && names_a_symlink(&walked) {
            ctx.set_return(errno_ret(ELOOP));
            return;
        }

        // `/proc/<pid>/exe` is a magic link to the process's executable
        // (`proc_exe_link` -> `mm->exe_file`); following it does not re-walk
        // link text. Chromium launches every child (network service,
        // renderers, GPU) with `execvp("/proc/self/exe", ...)`, so exec'ing
        // the procfs node itself failed every launch.
        //
        // So is /proc/self/fd/N (or /proc/<pid>/fd/N), which fexecve goes by:
        // glibc's fexecve and systemd 257's sd-executor spawn open the binary
        // O_PATH then execve("/proc/self/fd/<N>").
        //
        // Either leads to the open file's real filesystem path (on-disk binary)
        // or, failing that, to the file itself: a memfd — systemd seals its
        // sd-executor into one — or a program whose name is gone. Whether the
        // caller may follow it (`proc_fd_access_allowed`) is asked on the way.
        walked = match walked.follow_to_open_file(false) {
            Ok(walked) => walked,
            Err(errno) => {
                ctx.set_return(SyscallReturn::ok(errno as u64));
                return;
            }
        };
        if let Some((owner, link)) = walked.open_link() {
            match read_linked_image(task, owner, link, check) {
                Ok(image) => image_override = image,
                Err(errno) => {
                    ctx.set_return(errno_ret(errno));
                    return;
                }
            }
        }
        if image_override.is_none() {
            opened = Some(walked);
        }
    }
    let path: &str = &path_owned;

    // [VERIFY-PROBE] Unconditional (no trace feature, so it prints in a CLEAN
    // fast boot even while the console is otherwise quiet): mark when the
    // session reaches its compositor / shell. Its presence = the greeter got
    // past the session-bus step and the desktop path is unblocked; its absence
    // across a boot = still stuck. One substring check per execve (cold path).
    if path.contains("kwin_wayland")
        || path.contains("plasmashell")
        || path.contains("kwin_wrapper")
    {
        use core::fmt::Write as _;
        let _ = writeln!(narf_console::Writer, "SESSION-EXEC path={}", path);
    }

    #[cfg(feature = "syscall-trace")]
    if crate::syscall::syscall_trace_target_task() {
        use core::fmt::Write as _;
        let _ = writeln!(narf_console::ConsoleOnlyWriter, "EXECVE path={}", path);
    }

    // Step 2: copy argv + envp — each a NUL-terminated array of
    // user-mode `char *`, walked until the first null pointer.
    // An i386 execve/execveat (`compat_sys_execve`) passes arrays of 32-bit
    // pointers. Bounded as `do_execveat_common` bounds them: by the stack
    // rlimit (`bprm_stack_limits`), not by an entry count.
    let compat_arrays = ctx.in_ia32_syscall();
    let limit = exec_arg_limit(read_rlimit(current_task_id(), RLIMIT_STACK).map(|r| r.cur));
    let (argv_strs, envp_strs) =
        match copy_exec_args(argv_uptr, envp_uptr, compat_arrays, path.len(), limit) {
            Ok(args) => args,
            Err(errno) => {
                ctx.set_return(errno_ret(errno));
                return;
            }
        };
    let envp_refs: alloc::vec::Vec<&str> = envp_strs.iter().map(|s| s.as_str()).collect();

    // Open the image that a walk led to and read its sniffing
    // prefix. Returns the opened file, or a negative errno on failure (0 where
    // there was only a `check` to make). The errno
    // distinction is load-bearing: `execvp(3)` PATH-searches by execve'ing
    // each candidate and treating -ENOENT as "try the next dir" but -EINVAL/
    // -EIO as fatal. Returning EINVAL for a not-found path (the old behaviour)
    // aborted the search on the first miss, so any binary not in the first
    // PATH entry (e.g. weston in /usr/bin while PATH starts with /bin) was
    // "can't execute: Invalid argument" even though it existed.
    // Returns the image bytes AND the file they came from: the loader
    // demand-pages each PT_LOAD from the latter, so the bytes here serve only
    // the shebang sniff and the ELF metadata the parser needs.
    let read_exec = |walked: CheckedPath| -> Result<ExecOpen, i64> {
        // `do_open_execat` uses the namespace-wide LOOKUP_FOLLOW walk. A
        // filesystem-local walk restarts an absolute link at its mount root:
        // /home/daniel/.local/bin/codex then becomes /home/home/daniel/... on
        // a separately mounted /home, even though open/stat find the file.
        // The errnos of the walk are negative ones already, as this closure
        // returns them.
        let walked = walked.follow()?;
        let ep: &str = &walked;
        // Linux checks path_noexec on the file it opened, including each
        // script interpreter, rather than the mount containing a symlink.
        // Anonymous fd images never enter this path and have no mount.
        if narf_filesystem::any_restricted_mounts()
            && current_mount_flags_at(ep) & narf_filesystem::mnt_flags::NOEXEC != 0
        {
            return Err(-EACCES);
        }
        // Linux keeps file::f_path from do_open_execat through
        // set_mm_exe_file; capture the selected mount with the inode before
        // any image I/O, rather than resampling a possibly overmounted path.
        //
        // Resolve through the caller's PRIVATE mount namespace, not the global
        // registry: a systemd service sandbox unshare(NEWNS)s, recursively binds
        // its rootfs onto /run/systemd/mount-rootfs, and pivot_roots into it, so
        // the binary is reachable ONLY via that task's private mount table. The
        // O_PATH open in find_executable already resolves namespace-aware
        // (current_resolve_absolute); execve must match, or a pivoted service's
        // binary (e.g. systemd-udevd → ../../bin/udevadm) is invisible → ENOENT
        // → 203/EXIT_EXEC. (Global resolution only worked while a pivot_root bug
        // leaked the bind into the global registry.)
        // Pump every FS future with `poll_io_to_completion`, NOT the
        // budget-capped `poll_blocking`: the image read streams the whole
        // binary, and under concurrent block I/O (KDE startup streams tens of
        // MB of DSOs while services exec) one healthy read legitimately takes
        // more re-polls than poll_blocking's budget. The overrun surfaced as
        // execve(2) = EIO for large binaries exec'd at busy moments
        // (plasmashell, xdg-desktop-portal-kde, systemd-executor) while the
        // same binaries exec'd fine when quiet. Overrunning ALSO drops the
        // in-flight read future, abandoning a virtio-blk request that is
        // still DMA'ing into a scratch buffer Drop just returned to the pool
        // — the exact hazard poll_io_to_completion exists for, and which the
        // PT_INTERP read (read_path_from_vfs) already avoids the same way.
        let follow = walked.follows(true);
        let (ops, parent, mount) =
            match current_resolve_walked_with_root_identity(ep, |fs, root, rel, mount| {
                let result = if rel.is_empty() {
                    Some(
                        fs.root_file()
                            .map(|file| (file, None))
                            .ok_or(narf_filesystem::FsError::InvalidPath),
                    )
                } else if follow {
                    poll_io_to_completion(narf_filesystem::resolve_async_dentry_parent(root, rel))
                } else {
                    poll_io_to_completion(narf_filesystem::resolve_async_dentry_parent_nofollow(
                        root, rel,
                    ))
                };
                (result, mount)
            }) {
                Some((Some(Ok((o, parent))), mount)) => (o, parent, mount),
                // Nothing to look the name up in: ENOTDIR below a file.
                None => return Err(-path_lookup_errno(ep, None)),
                Some((
                    Some(Err(
                        narf_filesystem::FsError::NotFound | narf_filesystem::FsError::InvalidPath,
                    )),
                    _,
                )) => {
                    // This resolver opens files only: a directory (including a
                    // mount root) is InvalidPath, not a storage failure. Linux's
                    // do_open_execat/may_open rejects non-regular files as EACCES.
                    if stat_path_dir_aware(ep)
                        .is_some_and(|st| st.mode.file_type == narf_filesystem::FileType::Dir)
                    {
                        return Err(-EACCES);
                    }
                    return Err(-path_lookup_errno(ep, None));
                }
                // Genuinely-wedged device (2G-poll backstop exhausted) → EIO.
                // Loud: a silent EIO here cost a full debugging session (bash
                // reports only "Input/output error").
                Some((None, _)) => {
                    use core::fmt::Write as _;
                    let _ = writeln!(narf_console::Writer, "EXECVE-EIO resolve overrun path={ep}");
                    return Err(-EIO);
                }
                // Preserve filesystem errors; only actual I/O failures are EIO.
                Some((Some(Err(e)), _)) => {
                    let errno = copy_fs_errno(e);
                    if errno == EIO {
                        use core::fmt::Write as _;
                        let _ = writeln!(
                            narf_console::Writer,
                            "EXECVE-EIO resolve err={e:?} path={ep}"
                        );
                    }
                    return Err(-errno);
                }
            };
        may_exec_inode(current_task_id(), &*ops).map_err(|errno| -errno)?;
        let stat = ops.stat();
        // `security_file_open` for a file opened with `__FMODE_EXEC`.
        let open = crate::landlock::OpenFor {
            read: true,
            write: false,
            exec: true,
        };
        let image = crate::landlock::Found::File(&*ops);
        crate::landlock::file_open(current_task_id(), ep, image, open).map_err(|errno| -errno)?;
        crate::fsnotify::hooks::may_open(current_task_id(), &ops, ep, true)
            .map_err(|errno| -errno)?;
        // `do_open_execat` opens the image through `->open`, so the
        // directory it was found in checks it as an open would
        // (`fscrypt_file_open`: EPERM for a file not of an encrypted
        // directory's policy, ENOKEY for a locked one).
        if let Some(check) = parent
            .as_ref()
            .and_then(|parent| parent.check_open_child(ops.as_ref()))
        {
            match poll_io_to_completion(check) {
                Some(Ok(())) => {}
                Some(Err(e)) => return Err(-copy_fs_errno(e)),
                None => return Err(-EIO),
            }
        }
        let ops = open_served_file(ops, FMODE_EXEC, false).map_err(|errno| -errno)?;
        // `do_open_execat` -> `exe_file_deny_write_access`.
        let active = mount_active_at(current_task_id(), ep);
        let run = crate::fd::deny_write_access(&ops, active.as_deref()).map_err(|errno| -errno)?;
        // `open_exec`'s `f_path.mnt`: the mount the image was found on, if it is
        // still the one covering its path.
        let active = crate::mqueue::mount_reference(current_task_id(), ep, Some(mount.0))
            .map(|(_, active)| active);
        let file = opened_executable(alloc::sync::Arc::clone(&ops), ep, Some(mount), active, run);
        file.opened_to_run();
        // `bprm_execve`: `if (retval || bprm->is_check) goto out;`.
        if check {
            return Err(0);
        }
        let file_size = stat.size as usize;
        if file_size == 0 {
            return Err(-ENOEXEC); // ENOEXEC — empty file is not an executable
        }
        // No upper bound on image size. There used to be one — 64 MiB, E2BIG —
        // and it existed for one reason: the whole file was read into a `Vec`,
        // so a large binary was a large allocation and a 4 GiB one was a dead
        // kernel. Nothing allocates per byte of image any more. The header and
        // program headers are read, eagerly-copied segments are read a page at
        // a time into the frame they land in, demand-paged segments are read on
        // touch, and relocation tables stream through a fixed window; a
        // multi-gigabyte binary costs what its *touched pages* cost.
        //
        // Linux has no equivalent limit, and E2BIG is not even the error it
        // would use — that code is for argv/envp exceeding `MAX_ARG_STRLEN`,
        // which is checked separately. A real Chromium or Qt WebEngine build
        // clears 64 MiB on its own, so this rejected binaries Linux runs.
        // What still bounds an exec: RLIMIT_AS and the frame allocator, per
        // page actually touched, which is the bound that should apply.
        // Read only the PREFIX — enough to recognise a `#!` line and an ELF
        // header. The image itself is read through `ExecSource::File` below, a
        // segment at a time, and a demand-paged segment is not read here at
        // all. Linux does the same: `bprm->buf` is `BINPRM_BUF_SIZE` = 256
        // bytes, filled before any binfmt handler is consulted.
        let prefix_len = core::cmp::min(file_size, EXEC_PREFIX_BYTES);
        file.may_read(prefix_len).map_err(|errno| -errno)?;
        let mut buf = alloc::vec![0u8; prefix_len];
        let epoch = crate::mapped_file::read_epoch();
        let mut off = 0usize;
        while off < prefix_len {
            // Killable (`kernel_read`): see `ExecSource::read_exact_at`.
            let read = match crate::killable_wait::read_into(&ops, off as u64, &mut buf[off..]) {
                Ok(read) => read,
                Err(crate::killable_wait::Killed) => return Err(-EINTR),
            };
            match read {
                Some(Ok(0)) => break, // short read at EOF
                Some(Ok(n)) => off += n,
                // A read a fatal signal ended is -EINTR (`kernel_read`
                // returns the wait's error), not a storage failure; every
                // other read failure of the image is -EIO, as before.
                Some(Err(narf_filesystem::FsError::Interrupted)) => return Err(-EINTR),
                Some(Err(e)) => {
                    use core::fmt::Write as _;
                    let _ = writeln!(
                        narf_console::Writer,
                        "EXECVE-EIO read err={e:?} off={off} size={file_size} path={ep}"
                    );
                    return Err(-EIO);
                }
                // Only a genuinely-wedged device exhausts the 2G-poll
                // backstop. Loud, then EIO — never silently truncate.
                None => {
                    use core::fmt::Write as _;
                    let _ = writeln!(
                        narf_console::Writer,
                        "EXECVE-EIO read overrun off={off} size={file_size} path={ep}"
                    );
                    return Err(-EIO);
                }
            }
        }
        buf.truncate(off);
        file.accessed();
        crate::mapped_file::overlay_dirty(&ops, 0, &mut buf, epoch);
        Ok((buf, ops, file_size as u64, walked.into_path(), file))
    };

    // Step 3: read the image. A leading `#!` is an interpreter directive
    // (Linux fs/binfmt_script.c): re-target exec at the named interpreter
    // with the script path spliced into argv as
    //   [interp, optional-arg, scriptpath, original-argv[1..]]
    // Follow nested shebangs up to a small depth so a script interpreting a
    // script still terminates. Without this, every `#!`-script execve EINVALs.
    let mut cur_path = alloc::string::String::from(path);
    // `bprm->interp`: the name of the image being loaded as the caller (or
    // the `#!` line) spelled it. It is what a script interpreter receives as
    // its script argument and what AT_EXECFN carries; `cur_path` becomes the
    // path of the image that was loaded in the end.
    let mut cur_name = exec_name;
    let mut cur_argv: alloc::vec::Vec<alloc::string::String> = argv_strs.clone();
    let exec_src;
    // The resolved binary, when the image came from a filesystem path. Handing
    // it to the loader lets each PT_LOAD be demand-paged instead of copied, so
    // a process pays for the pages it touches. Anonymous fexecve/memfd
    // images retain their source fd object too, although the loader consumes
    // their copied bytes instead of a filesystem-backed ExecSource.
    let mut exec_file = image_override.as_ref().map(|image| image.file.ops.clone());
    let mut exe_identity = image_override.as_ref().map(|image| image.file.clone());
    let mut exec_mount_path = None;
    // fexecve fast path: the file is already in hand (a memfd fd with no
    // filesystem path). Skip path resolution + shebang — a fexecve'd image is
    // a real binary, and argv[0] is whatever the caller passed.
    if let Some(image) = image_override {
        if check {
            ctx.set_return(SyscallReturn::ok(0));
            return;
        }
        if crate::elf::ExecBytes::size(&image.source) < 64 {
            // Too small to be a valid ELF → ENOEXEC.
            ctx.set_return(errno_ret(ENOEXEC));
            return;
        }
        exec_src = image.source;
    } else {
        let Some(mut walked) = opened else {
            ctx.set_return(errno_ret(ENOENT));
            return;
        };
        let mut depth = 0u32;
        // A script is open, and nobody writes to it, until its interpreter is.
        let mut script = None;
        loop {
            let (prefix, resolved_ops, file_size, mount_path, file) = match read_exec(walked) {
                Ok(b) => b,
                Err(code) => {
                    ctx.set_return(SyscallReturn::ok(code as u64));
                    return;
                }
            };
            drop(script.take());
            if prefix.len() >= 2 && &prefix[..2] == b"#!" {
                if depth >= 4 {
                    ctx.set_return(errno_ret(ELOOP)); // -ELOOP
                    return;
                }
                depth += 1;
                let line_end = prefix
                    .iter()
                    .position(|&c| c == b'\n')
                    .unwrap_or(prefix.len());
                let line = core::str::from_utf8(&prefix[2..line_end])
                    .unwrap_or("")
                    .trim();
                // interpreter = first whitespace-delimited token; the remainder
                // (trimmed) is a SINGLE optional argument (Linux semantics).
                let (interp, optarg) = match line.find([' ', '\t']) {
                    Some(i) => {
                        let rest = line[i..].trim();
                        (&line[..i], if rest.is_empty() { None } else { Some(rest) })
                    }
                    None => (line, None),
                };
                if interp.is_empty() {
                    // Shebang with an empty interpreter name → ENOEXEC.
                    ctx.set_return(errno_ret(ENOEXEC));
                    return;
                }
                let mut new_argv: alloc::vec::Vec<alloc::string::String> = alloc::vec::Vec::new();
                new_argv.push(interp.into());
                if let Some(a) = optarg {
                    new_argv.push(a.into());
                }
                new_argv.push(cur_name.clone());
                new_argv.extend(cur_argv.iter().skip(1).cloned());
                // `open_exec(i_name)` walks from AT_FDCWD too, so a relative
                // interpreter (`#!./interp`) resolves against the cwd.
                walked = match walk_path(current_task_id(), interp, WalkStart::default()) {
                    Ok(walked) => walked,
                    Err(errno) => {
                        ctx.set_return(SyscallReturn::ok(errno as u64));
                        return;
                    }
                };
                cur_name = interp.into();
                cur_argv = new_argv;
                script = Some(file);
                continue;
            }
            if file_size < 64 {
                // Too small for a valid ELF and not a shebang → ENOEXEC.
                ctx.set_return(errno_ret(ENOEXEC));
                return;
            }
            exec_src = ExecSource::File {
                ops: alloc::sync::Arc::clone(&resolved_ops),
                size: file_size,
            };
            exe_identity = Some(file);
            exec_file = Some(resolved_ops);
            // Where the links that were followed led to.
            cur_path = name_for(current_task_id(), &mount_path);
            exec_mount_path = Some(mount_path);
            break;
        }
    }
    let argv_refs: alloc::vec::Vec<&str> = cur_argv.iter().map(|s| s.as_str()).collect();

    let task = current_task_id();

    // `prepare_bprm_creds`: whether the program may gain privileges depends on
    // who traces the thread, and that stays as it is from here until the
    // program is in place or the exec has failed. Another thread's exec that
    // came first ends this thread, or fails and lets it go on.
    let Ok(cred_guard) = crate::exec_lock::CredGuard::lock_interruptible(task) else {
        restart_interrupted_syscall(ctx, crate::user_task::SYSCALL_RESTART_NOINTR);
        return;
    };
    // `check_unsafe_exec`, and so does who shares the root and the directory.
    let fs_exec = FsExec::begin(task);
    // `bprm_execve`: the old program is about to go, the new one not loaded.
    sched_exec();

    // `bprm_creds_from_file`: the credential this exec will install, from
    // the file actually being mapped — after a `#!` line that is the
    // interpreter, whose set-id bits apply while the script's do not, as in
    // Linux (`bprm->file` has been swapped for the interpreter by then). The
    // mount lookup uses the same chrooted path `read_exec` resolved. An
    // anonymous fd image retains its source FileOps while the loader consumes
    // copied bytes, so credential preparation sees the source inode too.
    //
    // PREPARED here and COMMITTED only after the image loads: the loader
    // publishes the new ids and AT_SECURE in the auxv, and an exec that
    // fails to load must leave the caller's credential untouched. (Applying
    // it here, as before, returned ENOEXEC to a caller already running as
    // the set-user-ID file's owner.)
    let exec_cred = {
        let mount_path = exec_mount_path.unwrap_or_else(|| resolve_from_pin(task, &cur_path));
        // `bprm->file->f_path.mnt`: for a descriptor's own file, the mount it
        // was opened on, and not one that a path leads to now.
        let mount_id = exe_identity.as_ref().and_then(|exe| exe.mount_id);
        match exec_prepare_credentials(
            task,
            exec_file.as_deref(),
            &mount_path,
            mount_id,
            fs_exec.is_shared(),
        ) {
            Ok(cred) => cred,
            // `security_bprm_creds_from_file` failed (`get_file_caps`):
            // the exec fails before anything is loaded.
            Err(errno) => {
                ctx.set_return(errno_ret(errno));
                return;
            }
        }
    };
    let exec_aux = exec_auxv(task, &exec_cred);

    // Step 4: load the new image. exec REPLACES this process's image, so the
    // loaded `UserProcess` carries the caller's EXISTING pid — minting a fresh
    // one here (the pre-fix `load_user_process_with` behaviour) leaked one
    // pid-pool entry per exec, marching the pool toward PID_MAX exhaustion.
    // SAFETY: load_user_process_with_root's contract — identity-mapped low
    // 4 GiB, frame allocator initialised. Both hold by the time any user
    // task is running.
    // SAFETY: Valid memory or trusted environment
    let new_proc = match unsafe {
        crate::process::load_user_process_with_root_file(
            &exec_src,
            &argv_refs,
            &envp_refs,
            &exec_aux,
            None,
            crate::ProcessId(task_to_pid_raw(task).unwrap_or(task)),
            // Retaining an anonymous source for proc/credential identity
            // does not change its existing eager copied-image loader path.
            match &exec_src {
                ExecSource::File { ops, .. } => Some(ops),
                ExecSource::Mem(_) => None,
            },
            // AT_EXECFN — the name of the image being mapped as it was
            // spelled (relative stays relative, as `bprm->exec` does), and
            // not `argv_refs[0]`, which a caller may set to anything at all.
            // After a `#!` line it names the interpreter actually being
            // mapped.
            Some(cur_name.as_str()),
        )
    } {
        Ok(p) => p,
        // Linux: a dynamic binary whose PT_INTERP interpreter can't be
        // opened fails the execve with ENOENT. The loader hard-fails
        // rather than starting the image without ld.so — that "fallback"
        // executed _start against an unrelocated GOT and killed the fresh
        // process at rip=0 (#PF errcode 0x15, instruction fetch at 0).
        Err(crate::process::ProcessLoadError::InterpUnavailable) => {
            ctx.set_return(errno_ret(ENOENT)); // -ENOENT
            return;
        }
        // `open_exec` of the interpreter failed: its walk, or `path_noexec`.
        Err(crate::process::ProcessLoadError::InterpRefused(errno)) => {
            ctx.set_return(errno_ret(errno));
            return;
        }
        // `security_mmap_addr` refused one of the image's segments.
        Err(crate::process::ProcessLoadError::Load(crate::LoadBytesError::BelowMmapMinAddr)) => {
            ctx.set_return(errno_ret(EPERM));
            return;
        }
        // The file may well be a program: a shell must not go on to read it as
        // a script, as it does for ENOEXEC.
        Err(e) if e.is_out_of_memory() => {
            ctx.set_return(errno_ret(ENOMEM));
            return;
        }
        Err(_) => {
            // Malformed ELF (bad magic, unsupported class, etc.) → ENOEXEC.
            ctx.set_return(errno_ret(ENOEXEC));
            return;
        }
    };

    // The image is loaded: from here on the exec cannot fail, except by the
    // death of the process. What follows may run on another task's stack and
    // may never return, so no heap-owning local may be left in this frame.
    drop(argv_refs);
    drop(envp_refs);
    drop(exec_src);
    drop(cur_name);
    drop(argv_strs);
    drop(envp_strs);
    drop(path_owned);
    // The binary's `FileOps`: the mappings the new image needs, and
    // `/proc/<pid>/exe`, hold references of their own.
    drop(exec_file);
    let pid = task_to_pid_raw(task).unwrap_or(task);
    let image = alloc::boxed::Box::new(ExecImage {
        process: new_proc,
        cred: exec_cred,
        cred_guard,
        fs_exec,
        argv: cur_argv,
        path: cur_path,
        exe: exe_identity,
        old_tid: task_to_linux_tid_raw(task).unwrap_or(pid),
        filename,
        traced_call: crate::task_events::current_call(),
        new_task: false,
    });
    match crate::group_exec::de_thread(task, pid) {
        Ok(crate::group_exec::Survivor::Caller) => exec_commit(ctx, task, image),
        Ok(crate::group_exec::Survivor::Leader(group, leader)) => {
            crate::group_exec::hand_over(ctx, task, group, leader, image)
        }
        // The process is being killed, or is another thread's exec's now: a
        // SIGKILL ends this thread before it can look at the result.
        Err(()) => ctx.set_return(errno_ret(EAGAIN)),
    }
}

/// A loaded program, ready to replace the one the process runs: what
/// [`exec_commit`] needs from the lookup and loading half of execve.
pub(crate) struct ExecImage {
    process: crate::UserProcess,
    cred: ExecCred,
    /// Held since before `cred` was worked out. If the image runs on the group
    /// leader's task, that one releases it.
    cred_guard: crate::exec_lock::CredGuard,
    /// Held for as long as the other threads of the old program may clone.
    fs_exec: FsExec,
    argv: alloc::vec::Vec<alloc::string::String>,
    /// The binary that is mapped (the interpreter, for a script).
    path: alloc::string::String,
    exe: Option<crate::proc_identity::ExecutableFile>,
    /// The thread id the calling thread had, for the tracer.
    old_tid: u64,
    /// `bprm->filename` and the system call, for the tracepoints.
    filename: Option<alloc::string::String>,
    traced_call: u32,
    /// The image runs on the group leader's task, which had already exited,
    /// and not on the one that called execve.
    pub(crate) new_task: bool,
}

impl ExecImage {
    /// Frees the box here, and not at the end of [`exec_commit`], which is
    /// never reached.
    fn unbox(self: alloc::boxed::Box<Self>) -> Self {
        *self
    }
}

/// The tracer's reports of an exec (`ptrace_report_exec`) for the running
/// thread, which is about to start the new image at `entry` on the stack
/// `sp`: the context it trapped through takes the registers `start_thread`
/// gives the image, the reports show them, and what the tracer leaves in them
/// is kept in the thread's saved state for the jump into the image. False if
/// the context has no user frame to take them, and nothing was reported.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn report_exec_with_image(ctx: &mut dyn TrapContext, entry: u64, sp: u64, old_tid: u64) -> bool {
    let mut state = narf_scheduler::UserState::default();
    #[cfg(target_arch = "x86_64")]
    {
        // `start_thread_common`: the flags are X86_EFLAGS_IF, every other
        // register 0.
        state.rip = entry;
        state.rsp = sp;
        state.rflags = 0x202;
    }
    #[cfg(target_arch = "aarch64")]
    {
        state.pc = entry;
        state.sp = sp;
        state.spsr = narf_arch::aarch64::user_mode::USER_SPSR;
    }
    state.valid = 1;
    // SAFETY: a whole, initialised `UserState` of this arch.
    if !unsafe { ctx.load_user_state(core::ptr::addr_of!(state).cast()) } {
        return false;
    }
    crate::ptrace::ptrace_report_exec(ctx, old_tid);
    let task = current_task_id();
    crate::user_task::with_user_task_ctx(task, |uctx| {
        // SAFETY: the running thread's own context; `state` is a whole
        // `UserState`.
        unsafe { ctx.save_user_state(uctx.state.get() as *mut u8) }
    })
    .unwrap_or(false)
}

/// Test-only: [`report_exec_with_image`] for the running thread.
#[doc(hidden)]
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
pub(crate) fn __test_report_exec_with_image(
    ctx: &mut dyn TrapContext,
    entry: u64,
    sp: u64,
    old_tid: u64,
) -> bool {
    report_exec_with_image(ctx, entry, sp, old_tid)
}

/// The second half of execve, from `begin_new_exec` on: replace the program of
/// the process whose only thread is `task`, the current task. With per-task
/// kernel stacks this ends in the new image and does not return.
pub(crate) fn exec_commit(
    ctx: &mut dyn TrapContext,
    task: u64,
    image: alloc::boxed::Box<ExecImage>,
) {
    let ExecImage {
        process: new_proc,
        cred: exec_cred,
        cred_guard,
        fs_exec,
        argv: cur_argv,
        path: cur_path,
        exe,
        old_tid,
        filename,
        traced_call,
        new_task,
    } = image.unbox();
    // The other threads are gone.
    drop(fs_exec);
    // `begin_new_exec`: syscall user dispatch does not outlive the program.
    crate::sud::release_task(task);
    // `flush_thread` → `flush_ptrace_hw_breakpoint`: nor do its hardware
    // breakpoints.
    #[cfg(target_arch = "x86_64")]
    crate::ptrace::debugreg::flush_current(task);
    #[cfg(not(target_arch = "x86_64"))]
    crate::ptrace::hwdebug::flush_current(task);
    let argv_refs: alloc::vec::Vec<&str> = cur_argv.iter().map(|s| s.as_str()).collect();
    if new_task {
        if let Some(uctx) = crate::user_task::current_user_task() {
            // SAFETY: the leader's own task, past the end of its exit.
            unsafe { (*uctx).reset_waits_for_exec() };
        }
    }

    // Before the parent of a vfork, who may wait for these, runs again. A
    // thread whose exec runs on the leader's task did this in its own exit.
    if !new_task {
        exec_mm_release(task);
    }
    // CLONE_VFORK release: this child is now replacing its image, so it no
    // longer needs the shared address space — wake a parent suspended in
    // do_clone3's vfork park. (Load succeeded above, so the exec is committed.)
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    vfork_child_release(task_to_pid_raw(task).unwrap_or(task));
    exec_reset_exit_signals(task);

    // POSIX execve: reset caught signal handlers to SIG_DFL — their code
    // addresses belong to the old image. (Inherited e.g. via fork from a shell
    // that handles SIGCHLD; without this the next SIGCHLD branches to the stale
    // handler vaddr in the new image and crashes.) Mask + pending are kept.
    sigaction_exec_reset(task);
    crate::posix_timer::exit_itimers(task);
    // `SET_PERSONALITY` on the new image: x86_64's clears READ_IMPLIES_EXEC
    // and keeps everything else, so ADDR_NO_RANDOMIZE survives the exec it
    // was set for (`setarch -R prog`). An IA-32 image takes
    // `set_personality_ia32` and `elf_read_implies_exec` instead.
    personality_exec_image(task, &new_proc.address_space);
    // `arch_setup_new_exec`: a Speculative Store Bypass disable asked for
    // with PR_SPEC_DISABLE_NOEXEC does not reach the new image. This runs
    // on the exec'ing task, so the CPU's SSBD is dropped here too.
    crate::speculation::exec(task);
    // The alternate signal stack is in the OLD image's address space. A
    // surviving sp would have the next SA_ONSTACK delivery build a frame at
    // an address the new image repurposed (wild user-stack write).
    if let Some(m) = SIG_ALTSTACK.lock().as_mut() {
        m.remove(&task);
    }
    // FD_CLOEXEC sweep: close every fd marked close-on-exec (Linux
    // does this in the exec path). Without it, O_CLOEXEC fds leak
    // across exec — an fd-table leak that is also a sandbox-escape
    // vector (a descriptor the new image was never meant to inherit).
    // `begin_new_exec` runs `unshare_files()` first: a table shared with a
    // CLONE_FILES sibling (a CLONE_VM|CLONE_FILES|CLONE_VFORK spawner) is
    // copied, so the sweep never closes the sibling's descriptors.
    crate::fd::unshare_table(task);
    crate::fd::close_cloexec(task);
    let image_files =
        crate::perf_event::exec_image_files(task, &new_proc.loaded_mappings, &cur_path);
    // `exec_mmap` takes `exec_update_lock`: from the credential to the address
    // space, nobody finds one of them new and another one old.
    let Ok(update) = cred_guard.start_update() else {
        // Killed, with the old program half gone. This need not return, so
        // nothing may be left to drop.
        drop(image_files);
        drop(filename);
        drop(argv_refs);
        drop(new_proc);
        drop(cur_argv);
        drop(cur_path);
        drop(exe);
        drop(cred_guard);
        terminate_current_task(ctx, task, 9, false);
        return;
    };
    // Point of no return: install the credential. After the close-on-exec
    // sweep, as `begin_new_exec` orders it, so the dumpability change never
    // exposes descriptors that should already be gone.
    exec_commit_credentials(task, &exec_cred);

    // /proc/[pid]/cmdline + comm: preserve argv as NUL-separated
    // bytes, derive comm from argv[0]'s basename (Linux convention).
    set_proc_argv(task, &argv_refs);
    let renamed = argv_refs.first().and_then(|first| {
        let basename = first.rsplit('/').next().unwrap_or(first);
        publish_proc_comm(task, basename)
    });
    // Commit perf enable_on_exec and PERF_RECORD_COMM only after both the new
    // image and its Linux comm name have been published.
    let linked = exe.as_ref().and_then(executable_path);
    let shown = match &linked {
        Some(path) => path.as_str(),
        None => cur_path.trim_start_matches(HOST_ANCHORED),
    };
    crate::perf_event::on_exec(task, &new_proc.loaded_mappings, &image_files, shown);
    // After `perf_event_exec`, so that events which begin with the program see
    // these.
    crate::task_events::renamed(task, renamed);
    crate::task_events::executed(task, filename, old_tid);
    drop(image_files);
    // /proc/[pid]/exe: `cur_path` survived the shebang loop, so it names
    // the binary actually being mapped (the interpreter for scripts).
    set_proc_exe_image(task, &cur_path, exe);
    set_proc_image_mappings(task, &new_proc.loaded_mappings, shown);
    drop(linked);

    // `exec_task_namespaces`: the program goes into the time namespace that
    // the old one had for its children, and nothing has run in its memory yet.
    // `begin_new_exec` ends in SIGKILL if that fails.
    #[cfg(feature = "container")]
    if crate::time_ns::exec(task, &new_proc.address_space).is_err() {
        raise_group_signal(task, 9, GroupSigInfo::Kernel);
    }

    // Step 5: swap the scheduler slot's AS Arc. Without this the
    // poll path's later activate() would still target the old AS
    // until the future's process.address_space update lands.
    note_peak_memory(task);
    crate::task::with_task_local(task, |t| t.numa.exec());
    let prev_slot_as = if new_task {
        narf_scheduler::adopt_address_space(
            narf_scheduler::TaskId(task),
            new_proc.address_space.clone(),
        )
    } else {
        narf_scheduler::replace_address_space(
            narf_scheduler::TaskId(task),
            new_proc.address_space.clone(),
        )
    };
    // `ksm_execve`: PR_SET_MEMORY_MERGE survives execve.
    if let Some(old) = prev_slot_as.as_ref() {
        narf_memory::ksm::execve(old, &new_proc.address_space);
    }
    // `setup_new_exec`: who asks for access from now on asks about the new
    // program. Before the tracer is told of the exec, as it may do so then.
    drop(update);
    drop(cred_guard);

    // Own-stack model: there is no poll trap-back half to apply a staged
    // ExecRequest after a longjmp. Apply the new image inline — activate the new
    // AS + TLS, then enter the new entry at the TOP of this task's own kernel
    // stack (abandoning the execve syscall frames), which DIVERGES.
    //
    // BECAUSE it diverges, no destructor of any local still live at the jump
    // ever runs — the abandoned frames are simply overwritten by the next
    // trap. Every heap-owning local must therefore be dropped BY HAND before
    // the jump. The pre-fix version dropped nothing: each exec leaked the
    // `UserProcess` (including one strong `Arc<AddressSpace>`, which kept the
    // whole post-exec address space — PML4 tree + every faulted user frame —
    // alive FOREVER, surviving process exit), the ELF image buffer, and the
    // argv/envp copies. Under a process-churning desktop boot (~1 exec/s,
    // ~15 MiB/exec) that exhausted 8 GiB in ~5 minutes: the
    // "memory allocation of N bytes failed" kernel-heap OOM panic.
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    if narf_scheduler::stackful::user_own_stack_enabled() {
        #[cfg(feature = "native-ring")]
        let _ = crate::user_task::with_current_task_owner(native_exec_commit);
        let entry = new_proc.entry.0.as_u64();
        let rsp = new_proc.stack_top.as_u64();
        #[cfg(target_arch = "x86_64")]
        let fs_base = new_proc.fs_base;
        // An ELF32 image enters in compatibility mode (`start_thread_ia32`).
        #[cfg(target_arch = "x86_64")]
        let ia32 = new_proc.ia32;
        // The persistent reference is the CPU's active publication (Step 5)
        // while the task runs and the task's own `TaskMm` while it does not;
        // this local clone only bridges the activate() below.
        let new_as = new_proc.address_space.clone();
        // Borrow-holders first, then owners.
        drop(argv_refs);
        drop(new_proc);
        drop(cur_argv);
        drop(cur_path);
        narf_lib::sync::without_interrupts(|| {
            let _ = new_as.activate();
            crate::perf_event::exec_mm_switched(new_as.identity());
            // Publish the new CR3 so a later preempt/park resume re-activates the
            // post-execve AS (not the pre-execve one) — see set_current_user_cr3.
            #[cfg(target_arch = "x86_64")]
            {
                let cr3: u64;
                // SAFETY: Reading the current CPU's CR3 register has no side-effects.
                unsafe {
                    core::arch::asm!("mov {v}, cr3", v = out(reg) cr3,
                    options(nostack, nomem, preserves_flags));
                }
                narf_scheduler::stackful::set_current_user_cr3(cr3);
                // Linux flush_thread() resets all user xstate on a successful
                // exec. This own-stack path keeps the same task/FPU allocation and
                // jumps directly into the new image, so reset it explicitly before
                // abandoning the execve syscall continuation.
                assert!(
                    narf_scheduler::stackful::reset_current_user_fpu(),
                    "own-stack exec lost its published x86 FPU image"
                );
            }
        });
        // Demand-paged pages fault in on first touch after the jump below —
        // there is no eager page-in inside execve, matching Linux's
        // `binfmt_elf`, which maps with `elf_map` and reads zero file
        // bytes before the new image starts.
        // execve empties the TLS slots and nulls DS/ES/FS/GS (Linux
        // `flush_thread` clears `tls_array`, `start_thread_common` loads null
        // selectors) before the new image's FS/GS bases below: an i386
        // image's %gs descriptor must not survive into its successor.
        #[cfg(target_arch = "x86_64")]
        narf_scheduler::stackful::set_current_user_segments(
            [0; narf_arch::x86_64::segments::GDT_ENTRY_TLS_ENTRIES],
            narf_arch::x86_64::segments::UserSelectors::default(),
        );
        #[cfg(target_arch = "x86_64")]
        if let Some(fb) = fs_base {
            // SAFETY: canonical user vaddr from the new image's TLS staging.
            unsafe { narf_scheduler::set_user_fs_base(fb) };
            narf_scheduler::stackful::set_current_user_fs_base(fb);
        }
        // execve zeroes the GS base (Linux `start_thread_common`): the old
        // image's value must not survive into the new one.
        #[cfg(target_arch = "x86_64")]
        {
            // SAFETY: CPL0 syscall context, kernel GS live.
            unsafe { narf_arch::x86_64::user_mode::set_user_gs_base(0) };
            narf_scheduler::stackful::set_current_user_gs_base(0);
        }
        #[cfg(target_arch = "aarch64")]
        {
            // Linux arm64 flush_thread clears TLS and FPSIMD during exec.
            // NARF does not stage an AArch64 TLS image here, so the new image
            // begins with an explicit zero thread pointer. The clean Q/FP
            // state is loaded right before the jump into the new image below.
            // SAFETY: TPIDR_EL0 is writable at EL1.
            unsafe { narf_scheduler::set_user_tls_base(0) };
            narf_scheduler::stackful::set_current_user_tls_base(0);
        }
        // The new AS is active and referenced by the slot; the pre-exec AS
        // (if Step 5 displaced one) is dead to this task. Release both local
        // refs now — after activate(), so teardown of a last-ref pre-exec AS
        // never races the CR3 it used to back.
        shm_process_exit(task_to_pid_raw(task).unwrap_or(task), task);
        // The polling future owns a reference too, and this path never
        // returns to the poll that would swap it: install the new space
        // there, so the pre-exec one is released now rather than when the
        // task exits (it kept every exec'd daemon's fork-time address space
        // alive for the daemon's whole life).
        let future_as = crate::user_task::current_user_task().and_then(|uctx| {
            // SAFETY: this task's own exec, on its own stack; its future is
            // pinned in the task and is not being polled.
            unsafe { (*uctx).replace_process_address_space(new_as.clone()) }
        });
        drop(future_as);
        drop(new_as);
        drop(prev_slot_as);
        // Diagnostic: record any address-space `Arc` this jump abandons
        // (`/proc/narf/mm_orphans`).
        #[cfg(target_arch = "x86_64")]
        narf_scheduler::stackful::note_abandoned_stack();
        // Tell the tracer the exec happened — the exec report AND the execve
        // syscall-exit stop, in whichever order this tracer's options ask
        // for — once the new image is in place, with its registers
        // (`start_thread` comes before both on Linux), and start it with what
        // the tracer left in them.
        crate::task_events::exec_returned(traced_call);
        let traced =
            crate::ptrace::is_traced(task) && report_exec_with_image(ctx, entry, rsp, old_tid);
        let top = narf_scheduler::stackful::current_stackful_stack_top();
        // `flush_thread`'s clean FPSIMD state for the new image. Loaded last,
        // right before each jump: kernel code is hard-float, so anything
        // compiled in between could leave kernel values in the vector
        // registers the new image starts with.
        #[cfg(target_arch = "aarch64")]
        let reset_fp = narf_arch::aarch64::UserFpState::zeroed();
        // This jump skips the syscall return path: its last look at who may
        // share the core, its CPU-time hook, and the end of the mark that a
        // call restarted after a wait leaves.
        // SAFETY: this task's stack at the end of its exec, with no lock held;
        // the jump below restores the user's interrupt state.
        unsafe {
            narf_scheduler::stackful::settle_core_before_user_entry();
        }
        narf_scheduler::cputime::user_enter();
        if let Some(uctx) = crate::user_task::current_user_task() {
            // SAFETY: the task's own pinned context; atomic store only.
            unsafe {
                (*uctx)
                    .syscall_parked_restarting
                    .store(false, Ordering::Release);
            }
        }
        if traced {
            if let Some(uctx) = crate::user_task::current_user_task() {
                // SAFETY: the task's own context, which holds the registers
                // its tracer left; not on the stack the jump resets.
                let state = unsafe { (*uctx).state.get() as *const narf_scheduler::UserState };
                #[cfg(target_arch = "x86_64")]
                if ia32 {
                    // SAFETY: as below, in compatibility mode.
                    unsafe {
                        narf_arch::x86_64::user_mode::enter_user_mode_compat_resume_at_top(
                            state, top,
                        )
                    };
                }
                // SAFETY: `reset_fp` is live and aligned and FPEN is enabled;
                // new AS active; the state is the new image's, as the tracer
                // left it; resets the kernel stack to this task's top.
                unsafe {
                    #[cfg(target_arch = "aarch64")]
                    narf_arch::aarch64::restore_user_fp_state(reset_fp.as_ptr());
                    narf_scheduler::enter_user_mode_resume_at_top(state, top)
                };
            }
        }
        #[cfg(target_arch = "x86_64")]
        if ia32 {
            // SAFETY: as below; the loader mapped entry/rsp below 4 GiB. CS =
            // __USER32_CS with the fresh-image data segments and zero FS/GS
            // bases (Linux `start_thread_ia32`).
            unsafe { narf_arch::x86_64::user_mode::enter_user_mode_compat_at_top(entry, rsp, top) };
        }
        // SAFETY: `reset_fp` (aarch64) is live and aligned and FPEN is
        // enabled; new AS active; entry/rsp mapped by the loader; resets the
        // EL1 exception stack to this task's top and enters the new image.
        unsafe {
            #[cfg(target_arch = "aarch64")]
            narf_arch::aarch64::restore_user_fp_state(reset_fp.as_ptr());
            narf_scheduler::enter_user_mode_at_top(entry, rsp, top)
        };
    }

    // Tell the tracer the exec happened (see the own-stack path above).
    crate::ptrace::ptrace_report_exec(ctx, old_tid);

    // Step 6: package the new image into an ExecRequest and
    // publish via the calling task's UserTaskCtx so the polling
    // routine can apply it after the longjmp returns.
    let req = alloc::boxed::Box::new(crate::user_task::ExecRequest {
        new_as: new_proc.address_space.clone(),
        entry: new_proc.entry.0.as_u64(),
        stack_top: new_proc.stack_top.as_u64(),
        fs_base: new_proc.fs_base,
        ia32: new_proc.ia32,
    });
    let uctx_ptr = match crate::user_task::current_user_task() {
        Some(p) => p,
        None => {
            // No active user-task ctx — execve called outside a
            // polling future (e.g. from a kernel-test stub). Roll
            // back the slot AS swap and bail.
            //
            // -ENOSYS, not the old `invalid_op()`. `invalid_op` leaves
            // `value` at 0, and 0 from execve means the exec SUCCEEDED —
            // which for execve is a claim nothing else makes: the caller
            // continues as though it were now the new program, inside the
            // old one. Linux's execve returns only on failure, so any value
            // a caller can observe must be an error, and -ENOSYS says this
            // kernel could not perform the exec here.
            ctx.set_return(errno_ret(ENOSYS)); // -ENOSYS
            return;
        }
    };
    // SAFETY: uctx_ptr is valid for the duration of the polling
    // routine's user-mode round-trip (the routine pinned it).
    // SAFETY: Valid memory or trusted environment
    unsafe {
        let prev = (*uctx_ptr)
            .pending_exec
            .swap(alloc::boxed::Box::into_raw(req), Ordering::AcqRel);
        if !prev.is_null() {
            // Another execve was queued and never consumed — drop it
            // so the frame doesn't leak.
            let _ = alloc::boxed::Box::from_raw(prev);
        }
    }

    // Step 7-9: longjmp into the polling routine via the EXECVE
    // hook. save_user_state populates the slot for invariant; the
    // EXECVE branch ignores the saved RIP/RSP since the new image
    // has its own entry.
    if let Some(uctx) = crate::user_task::current_user_task() {
        // SAFETY: same — uctx is live throughout the round-trip.
        unsafe {
            let uc = &*uctx;
            ctx.save_user_state(uc.state.get() as *mut u8);
            *uc.exit_reason.get() = crate::user_task::EXIT_REASON_EXECVE;
        }
    }
    let hook = crate::user_task::execve_hook();
    if let Some(h) = hook {
        // The hook longjmps back into the polling routine and never returns
        // — the same divergence discipline as the own-stack branch above
        // applies: destructors of locals still live here never run, so drop
        // every heap-owning local by hand first. (`req` was consumed into
        // `pending_exec`; the ExecRequest itself is freed by the poll that
        // applies it.)
        shm_process_exit(task_to_pid_raw(task).unwrap_or(task), task);
        drop(argv_refs);
        drop(new_proc);
        drop(cur_argv);
        drop(cur_path);
        drop(prev_slot_as);
        // SAFETY: hook is a fn ptr installed at boot; uctx is live.
        unsafe { h(uctx_ptr) };
        // longjmp doesn't return; if it does (no jmp buf installed),
        // surface a clean error.
    }
    // Fallback path — execve not wired (e.g. early boot or test). -ENOSYS
    // for the same reason as the no-user-ctx arm above: 0 from execve is
    // "you are now the new program".
    ctx.set_return(errno_ret(ENOSYS)); // -ENOSYS
}

/// The executable `/proc/self/exe`, `/proc/thread-self/exe` or
/// `/proc/<pid>/exe` names for a caller `task`, as the caller-view path exec
/// recorded. `None` for any other path, or a task that has not exec'd.
pub(crate) fn proc_exe_magic_target(task: u64, path: &str) -> Option<alloc::string::String> {
    let owner = proc_exe_link_owner(task, path)?;
    executable_name_of(owner).map(|exe| exe.as_ref().clone())
}

/// The name that the program which `owner` runs was started by, in the view that
/// its process had.
fn executable_name_of(owner: u64) -> Option<Arc<alloc::string::String>> {
    let name = |task| crate::proc_identity::read(task, |state| state.exe.clone()).flatten();
    name(owner).or_else(|| name(proc_pid_to_tid(task_to_pid_raw(owner)?)))
}

/// The file that `owner` runs (`get_task_exe_file`).
fn executable_of(owner: u64) -> Option<crate::proc_identity::ExecutableFile> {
    let file = |task| crate::proc_identity::read(task, |state| state.exe_file.clone()).flatten();
    file(owner).or_else(|| file(proc_pid_to_tid(task_to_pid_raw(owner)?)))
}

/// The task a `/proc/self/exe`, `/proc/thread-self/exe`, `/proc/<pid>/exe` or
/// `/proc/<pid>/task/<tid>/exe` link (caller view) refers to.
fn proc_exe_link_owner(task: u64, path: &str) -> Option<u64> {
    proc_dir_task(task, path.strip_prefix("/proc/")?.strip_suffix("/exe")?)
}

/// Whether all that is known of the program that `owner` runs is a name, which
/// is walked then. An exec always knows the file, and so does the kernel when it
/// starts a program from one; only tests give a name alone.
fn runs_by_name(owner: u64) -> bool {
    executable_of(owner).is_none() && executable_name_of(owner).is_some()
}

/// Parse `/proc/self/fd/<N>`, `/proc/thread-self/fd/<N>`,
/// `/proc/<pid>/fd/<N>` or `/proc/<pid>/task/<tid>/fd/<N>` → the fd number
/// `N`. These are the magic symlinks glibc's fexecve / systemd's spawn execve.
pub(crate) fn parse_proc_self_fd(path: &str) -> Option<u32> {
    let (who, rest) = path.strip_prefix("/proc/")?.split_once("/fd/")?;
    if !is_proc_task_dir(who) {
        return None;
    }
    // Reject a trailing sub-path (e.g. /proc/self/fd/3/foo) — only the bare fd.
    if rest.is_empty() || rest.contains('/') {
        return None;
    }
    rest.parse::<u32>().ok()
}

/// Parse a proc-fd magic-link path after pathname resolution has applied the
/// caller's chroot. The VFS resolver uses host-view paths so it can cross
/// mounts; proc magic-link syntax is defined in the task's visible namespace.
///
/// This is deliberately a boundary-aware prefix strip: a chroot at `/srv/a`
/// must not make `/srv/another/proc/self/fd/3` look like a proc magic link.
///
/// Returns the descriptor's OWNER with it: `(task whose table holds it, N)`.
/// `/proc/<pid>/fd/N` names the pid's descriptor N, not the caller's
/// (`proc_fd_link` uses the target task's files table).
pub(crate) fn parse_proc_fd_magic_link(task: u64, host_path: &str) -> Option<(u64, u32)> {
    proc_fd_link_owner(task, visible_path_of(task, host_path)?)
}

/// `host_path` (chroot applied) as the task names it, or `None` when it lies
/// outside the task's root. Boundary-aware: a chroot at `/srv/a` does not
/// strip `/srv/another`.
fn visible_path_of(task: u64, host_path: &str) -> Option<&str> {
    match root_dir_prefix(task).as_deref() {
        Some(prefix) if prefix != "/" => {
            let rest = host_path.strip_prefix(prefix)?;
            if rest.is_empty() {
                Some("/")
            } else if rest.starts_with('/') {
                Some(rest)
            } else {
                None
            }
        }
        _ => Some(host_path),
    }
}

/// `/proc/{self,thread-self,<pid>}/{root,cwd,exe}` — the per-task magic links
/// whose target is an ordinary pathname — as named in the task's VISIBLE
/// namespace. Boundary-aware chroot strip, like [`parse_proc_fd_magic_link`]:
/// a chroot at `/srv/a` must not make `/srv/another/proc/self/root` match.
fn proc_task_link_path(task: u64, host_path: &str) -> bool {
    let visible = match root_dir_prefix(task).as_deref() {
        Some(prefix) if prefix != "/" => match host_path.strip_prefix(prefix) {
            Some("") => "/",
            Some(rest) if rest.starts_with('/') => rest,
            _ => return false,
        },
        _ => host_path,
    };
    let Some(rest) = visible.strip_prefix("/proc/") else {
        return false;
    };
    let Some((who, leaf)) = rest.rsplit_once('/') else {
        return false;
    };
    matches!(leaf, "root" | "cwd" | "exe")
        && is_proc_task_dir(who)
        && host_path
            .rsplit_once('/')
            .is_some_and(|(dir, _)| is_on_procfs(dir))
}

/// The pathname a `/proc/<pid>/{root,cwd,exe}` magic link points at, for a
/// caller that wants to FOLLOW it rather than read it.
///
/// Linux follows these with `nd_jump_link` (`fs/proc/base.c`), which installs
/// the target `path` directly and therefore crosses mounts by construction.
/// NARF resolves a symlink inside the filesystem that owns it, and
/// `resolve_async_dentry_ext` restarts an ABSOLUTE target at that
/// filesystem's own mount root — so `/proc/<pid>/root`, whose target is `/`,
/// runs out of components inside procfs and the walk reports ENOENT. Callers
/// use this to restart the walk at the task's root instead.
///
/// The target comes from the procfs node itself (resolved NOFOLLOW and read),
/// so procfs keeps ownership of pid-namespace translation and of rendering the
/// path in the reader's root frame — see `proc_root_path`. The returned string
/// is therefore a VISIBLE pathname, suitable for handing back to an entry
/// point that applies the caller's chroot.
///
/// This is load-bearing for the desktop audio stack: PipeWire's access module
/// opens `/proc/<peer-pid>/root` to look for `.flatpak-info`, and reads a
/// failed open as "this client is sandboxed", parking the connection until it
/// is disconnected (`src/modules/flatpak-utils.h`, `module-access.c`). Every
/// PipeWire client in a container hangs at connect without it.
pub(crate) fn proc_task_link_target(task: u64, host_path: &str) -> Option<alloc::string::String> {
    if !proc_task_link_path(task, host_path) {
        return None;
    }
    let node = current_resolve_absolute(host_path, |_fs, root, rel| {
        if rel.is_empty() {
            return None;
        }
        poll_io_to_completion(narf_filesystem::resolve_async_dentry_ext(root, rel, false))
            .and_then(|r| r.ok())
    })
    .flatten()?;
    if node.stat().mode.file_type != narf_filesystem::FileType::Symlink {
        return None;
    }
    let mut buf = [0u8; 4096];
    let n = poll_io_to_completion(node.read(0, &mut buf)).and_then(|r| r.ok())?;
    let target = core::str::from_utf8(&buf[..n]).ok()?;
    // A relative target needs no help: the filesystem-local resolver reaches
    // it already. Only an absolute one escapes the mount.
    if !target.starts_with('/') {
        return None;
    }
    Some(alloc::string::String::from(target))
}

/// What the `/proc/<pid>/{root,cwd,exe}` link that [`proc_task_link_target`]
/// read jumps to.
fn proc_task_link_inode(task: u64, host_path: &str) -> Option<narf_filesystem::HeldInode> {
    use narf_filesystem::procfs::pid_ext::PidExtField;
    let (who, leaf) = visible_path_of(task, host_path)?
        .strip_prefix("/proc/")?
        .rsplit_once('/')?;
    let owner = proc_dir_task(task, who)?;
    let field = match leaf {
        "root" => PidExtField::Root,
        "cwd" => PidExtField::Cwd,
        "exe" => PidExtField::Exe,
        _ => return None,
    };
    let tid = task_to_linux_tid_raw(owner)
        .or_else(|| task_to_pid_raw(owner))
        .unwrap_or(owner);
    proc_link_inode(tid, field)
}

/// `__FMODE_EXEC`: with it in the flags of an open, a server sees that the file
/// is to be executed.
pub(crate) const FMODE_EXEC: u64 = 0x20;

/// What `do_open_execat` asks of the file it has found (`may_open` with
/// MAY_EXEC): it is a regular file, and the task may execute it by its mode and
/// ACL. A capability overrides those only for a file with at least one x bit.
/// Errors are POSITIVE errnos.
#[inline(never)]
pub(crate) fn may_exec_inode(task: u64, file: &dyn narf_filesystem::FileOps) -> Result<(), i64> {
    let is_regular =
        |mode: narf_filesystem::Mode| mode.file_type == narf_filesystem::FileType::File;
    if !file.admits_caller() || !is_regular(file.stat().mode) {
        return Err(EACCES);
    }
    // Some filesystems know the mode only once the inode is read.
    let mode = match poll_io_to_completion(file.stat_async()) {
        Some(Ok(stat)) => stat.mode,
        Some(Err(error)) => return Err(copy_fs_errno(error)),
        None => return Err(EIO),
    };
    if !is_regular(mode) {
        return Err(EACCES);
    }
    // `fuse_permission` without `default_permissions`: whose x bit it is does
    // not matter, the server decides when the file is opened.
    if file.setattr_forced() {
        return if mode.perms & 0o111 != 0 {
            Ok(())
        } else {
            Err(EACCES)
        };
    }
    let (uid, gid) = file.owners();
    let request = narf_filesystem::AccessRequest {
        read: false,
        write: false,
        exec: true,
    };
    node_permission(task, Some(file), mode.perms, uid, gid, false, request)
}

/// The image in the open file that `link` of `owner` leads to (for
/// `execveat(fd,"", AT_EMPTY_PATH)` on a pathless fd such as a memfd, and for a
/// program whose name is gone). Returns None if the fd isn't open, or a file
/// that is on no mount can't be read. For a `check` (`AT_EXECVE_CHECK`) it is
/// not read.
///
/// `Err` is the positive errno of a file that the calling `task` may not
/// execute.
pub(crate) fn read_linked_image(
    task: u64,
    owner: u64,
    link: OpenLink,
    check: bool,
) -> Result<Option<ExecOverride>, i64> {
    let Some((ops, description)) = linked_file(owner, link) else {
        return Ok(None);
    };
    // Asked again with the file in hand: `owner` may have started another
    // program since, and the file may be one of that.
    if !may_follow_proc_fd(task, owner, PtraceCreds::Fs) {
        return Err(EACCES);
    }
    if path_noexec(&*ops, Some(&description)) {
        return Err(EACCES);
    }
    may_exec_inode(task, &*ops)?;
    crate::landlock::reopen_to_execute(task, &description, &*ops)?;
    crate::fsnotify::hooks::may_open_again(&description, true)?;
    let ops = open_served_file(ops, FMODE_EXEC, false)?;
    let run = crate::fd::deny_write_access(&ops, description.mount_reference().as_deref())?;
    Ok(read_file_image(ops, &description, run, check))
}

fn read_file_image(
    ops: alloc::sync::Arc<dyn narf_filesystem::FileOps>,
    description: &crate::fd::OpenFileDescription,
    run: Option<Arc<narf_filesystem::write_count::WriteCount>>,
    check: bool,
) -> Option<ExecOverride> {
    // Pin source and OFD together before a CLONE_FILES sibling may reuse fd.
    // name() and all inode/I/O operations run after the fd-table lock.
    let name = description.name();
    // `execveat(fd, "", AT_EMPTY_PATH)` runs the descriptor's own file, on the
    // mount it was opened through.
    let opened = crate::fd::open_without_descriptor(&ops, run, crate::fd::O_RDONLY);
    crate::fd::names::bind_again(&opened, description);
    let file = crate::proc_identity::ExecutableFile {
        ops: ops.clone(),
        mount_id: name.as_ref().and_then(|name| name.mount_id),
        mount_root: name.is_some_and(|name| name.mount_root),
        opened: Some(opened),
    };
    file.opened_to_run();
    // For a check nobody reads it. As a file of its own, it does not have the
    // descriptor's `O_NOATIME`.
    if !check {
        file.accessed();
    }
    // A file of a mounted filesystem is read as it is needed, like one that a
    // path leads to.
    if check || !crate::landlock::is_internal(&*ops) {
        let size = ops.stat().size;
        return Some(ExecOverride {
            source: ExecSource::File { ops, size },
            file,
        });
    }
    let size = ops.stat().size as usize;
    if size > 64 * 1024 * 1024 {
        return None;
    }
    let epoch = crate::mapped_file::read_epoch();
    // Fallible, as in `read_path_and_file_from_vfs`: memory pressure fails
    // the exec instead of panicking the kernel.
    let mut buf = alloc::vec::Vec::new();
    if buf.try_reserve_exact(size).is_err() {
        return None;
    }
    buf.resize(size, 0u8);
    let mut off = 0usize;
    while off < size {
        // Same rule as the main image read in read_exec: an exec image read
        // is never pumped with the budget-capped poll_blocking (overrun both
        // fails a healthy exec AND drops an in-flight block-I/O future).
        // Killable (`kernel_read`): see `ExecSource::read_exact_at`.
        match crate::killable_wait::read_into(&ops, off as u64, &mut buf[off..]) {
            Ok(Some(Ok(0))) => break,
            Ok(Some(Ok(n))) => off += n,
            _ => return None,
        }
    }
    buf.truncate(off);
    crate::mapped_file::overlay_dirty(&ops, 0, &mut buf, epoch);
    // What is too short for a program the caller finds out (ENOEXEC).
    Some(ExecOverride {
        source: ExecSource::Mem(buf),
        file,
    })
}

/// Parse a NUL-separated user-supplied string pack into a Vec of
/// kernel-owned `String`s. Returns Err on any UTF-8 violation,
/// pointer issue, or pack-too-long-without-terminator condition.
///
/// Pack format: zero or more strings, each terminated by a NUL
/// byte. The pack itself is `len` bytes long; we read until we
/// see len bytes total. An empty pack (len == 0) returns an
/// empty Vec (legal — `execve` with no argv).
#[allow(dead_code)] // TODO(narf): unused — reserved for a not-yet-wired path
fn copy_user_pack(
    ptr: *const u8,
    len: usize,
) -> Result<alloc::vec::Vec<alloc::string::String>, ()> {
    if len == 0 {
        return Ok(alloc::vec::Vec::new());
    }
    if ptr.is_null() || len > 64 * 1024 {
        return Err(());
    }
    // Copy the whole pack into a kernel Vec under the SMAP bracket first,
    // then parse without touching user memory again.
    let mut buf = alloc::vec![0u8; len];
    // SAFETY: ptr is a user VA; SMAP bracket inside copy_from_user.
    unsafe { copy_from_user(&mut buf, ptr as u64) }.map_err(|_| ())?;
    // Split on NUL boundaries.
    let mut out = alloc::vec::Vec::new();
    let mut start = 0usize;
    for i in 0..buf.len() {
        if buf[i] == 0 {
            if start < i {
                let s = core::str::from_utf8(&buf[start..i]).map_err(|_| ())?;
                out.push(alloc::string::String::from(s));
            }
            start = i + 1;
        }
    }
    Ok(out)
}

// ── mount / umount2 / statfs / fstatfs ─────────────────────────────
//
// POSIX-2017 mount-control surface. The kernel's `narf_filesystem`
// crate already exposes a cap-gated VfsRegistry; these handlers wire
// userspace through to it. The cap-mint (a `Cap<MountPoint, Grant>`)
// is TCB-only — userspace cannot forge one — so the syscall itself
// is the privilege boundary. Today we accept any caller; once UID/
// GID land we'll gate on UID==0 (root) per POSIX `mount(2)`.

#[allow(dead_code)]
fn copy_user_str(ptr: *const u8, len: usize, cap: usize) -> Result<alloc::string::String, ()> {
    if len == 0 || ptr.is_null() || len > cap {
        return Err(());
    }
    let mut buf = alloc::vec![0u8; len];
    // SAFETY: ptr is a user VA; SMAP bracket inside copy_from_user.
    unsafe { copy_from_user(&mut buf, ptr as u64) }.map_err(|_| ())?;
    alloc::string::String::from_utf8(buf).map_err(|_| ())
}

/// Copy a path string from userspace into a kernel-owned `String`.
///
/// - `ptr`: raw userspace pointer (u64 — already cast from *const u8)
/// - `len`: byte length of the path string
///
/// Uses [`copy_from_user`] for the SMAP-bracketed copy, then validates
/// as UTF-8.  Returns `None` on null pointer, zero length, length > 4 KiB,
/// copy failure, or UTF-8 violation.
///
/// Under `linux-compat`, absolute paths are rewritten through the
/// calling task's chroot prefix (if any) so every path-resolving
/// syscall transparently respects chroot(2) / pivot_root(2). Use
/// `copy_user_path_raw` to bypass the chroot rewrite (the chroot
/// syscalls themselves want the literal user string).
fn copy_user_path(ptr: u64, len: usize) -> Option<alloc::string::String> {
    let raw = copy_user_path_raw(ptr, len)?;
    Some(apply_chroot(&raw))
}

/// Copy a NUL-terminated C string from user memory. Reads up to
/// `max_len` bytes (defensive cap) and stops at the first NUL.
/// Returns `None` on any of: null ptr, copy fault, non-UTF-8,
/// no NUL within `max_len`.
///
/// Used by execve(2), stat(2), and friends — Linux-shape syscalls
/// whose path arg is just a bare user pointer with no length, and
/// the kernel finds the end at the NUL.
pub(crate) fn copy_user_cstr(ptr: u64, max_len: usize) -> Option<alloc::string::String> {
    copy_user_cstr_checked(ptr, max_len).ok()
}

/// `fs/namei.c::getname_flags` — copy a NUL-terminated path from user
/// memory, reporting WHY it failed.
///
/// ```text
/// len = strncpy_from_user(kname, filename, EMBEDDED_NAME_MAX);
/// if (unlikely(len < 0))          { ... return ERR_PTR(len); }   /* -EFAULT */
/// ...
/// if (unlikely(len == PATH_MAX))  { ... return ERR_PTR(-ENAMETOOLONG); }
/// ```
///
/// Linux distinguishes two failures that [`copy_user_cstr`] folds into one
/// `None`: a pointer it cannot read is -EFAULT, and a path that reaches
/// PATH_MAX without a terminator is -ENAMETOOLONG. Every path syscall that
/// mapped `None` to EFAULT therefore reported a bad POINTER for a caller
/// whose pointer was fine and whose PATH was too long — which sends a
/// program looking at the wrong argument entirely.
///
/// LINUX-GAP: a path that is valid bytes but not valid UTF-8 still takes
/// the -EFAULT arm. Linux paths are byte strings with no encoding, so it
/// has no counterpart to this case at all; NARF's VFS is UTF-8-only, and
/// inventing an errno here would be a guess rather than a mapping.
pub(crate) fn copy_user_cstr_checked(
    ptr: u64,
    max_len: usize,
) -> Result<alloc::string::String, i64> {
    if ptr == 0 || max_len == 0 || max_len > MAX_ARG_STRLEN {
        return Err(EFAULT);
    }
    // Bulk-reading `max_len` blindly would walk past the NUL into
    // pages that may not be mapped (a path string that ends near a
    // page boundary). Read in page-sized chunks until we find the
    // NUL or hit `max_len`.
    let mut out = alloc::vec::Vec::with_capacity(64);
    let mut chunk = [0u8; 64];
    let mut cursor = ptr;
    let end_cap = ptr.saturating_add(max_len as u64);
    while cursor < end_cap {
        // Never cross a page boundary: bytes beyond a NUL are irrelevant but
        // the following page may legitimately be unmapped. A small stack
        // chunk covers ordinary path components without allocating and
        // copying the entire remainder of the page on every syscall.
        let next_page = (cursor + 0x1000) & !0xFFF;
        let chunk_end = next_page
            .min(end_cap)
            .min(cursor.saturating_add(chunk.len() as u64));
        let chunk_len = (chunk_end - cursor) as usize;
        // SAFETY: SMAP bracket inside copy_from_user; pointer
        // validated against canonical range there.
        // SAFETY: Valid memory or trusted environment
        unsafe { copy_from_user(&mut chunk[..chunk_len], cursor) }.map_err(|_| EFAULT)?;
        if let Some(nul_pos) = chunk[..chunk_len].iter().position(|&b| b == 0) {
            out.extend_from_slice(&chunk[..nul_pos]);
            // Linux (`fs/namei.c::getname_flags`) copies a path as an opaque
            // byte string — it does NOT validate UTF-8. The bytes here were
            // fully readable (every `copy_from_user` above returned Ok), so a
            // non-UTF-8 path is NOT a bad address: returning EFAULT was wrong
            // and diverged from Linux, which resolves the exact bytes and, for
            // a name no file has, returns ENOENT. NARF's VFS is UTF-8-keyed and
            // cannot store a non-UTF-8 name, so a lossy decode yields a name
            // that matches no real entry → NotFound → ENOENT — the same
            // observable result Linux gives for a non-representable path. This
            // matters in practice: fontconfig scanning a directory builds
            // `<dir>/<name>` paths and openat()s them with `ignore_missing`;
            // a spurious EFAULT (instead of ENOENT) on a stray/garbage tail
            // turned a survivable "skip this entry" into a fatal error.
            return match alloc::string::String::from_utf8(out) {
                Ok(path) => Ok(path),
                Err(err) => Ok(alloc::string::String::from_utf8_lossy(err.as_bytes()).into_owned()),
            };
        }
        out.extend_from_slice(&chunk[..chunk_len]);
        cursor = chunk_end;
    }
    // `len == PATH_MAX` with no terminator — the path is too long, the
    // pointer was perfectly readable.
    Err(ENAMETOOLONG)
}

/// `MAX_ARG_STRLEN` (`include/uapi/linux/binfmts.h`): one argv/envp string,
/// NUL included.
const MAX_ARG_STRLEN: usize = 32 * 4096;

/// `ARG_MAX` (`include/uapi/linux/limits.h`): the floor of the argument
/// budget, whatever the stack rlimit.
const ARG_MAX: u64 = 131072;

/// The argument budget of `fs/exec.c::bprm_stack_limits`: a quarter of the
/// stack rlimit, at most three quarters of `_STK_LIM`, at least `ARG_MAX`.
/// It covers the strings and the argv/envp pointer arrays together.
///
/// ```text
/// limit = _STK_LIM / 4 * 3;
/// limit = min(limit, bprm->rlim_stack.rlim_cur / 4);
/// limit = max_t(unsigned long, limit, ARG_MAX);
/// ```
fn exec_arg_limit(stack_rlimit: Option<u64>) -> u64 {
    let quarter = stack_rlimit.unwrap_or(STK_LIM) / 4;
    (STK_LIM / 4 * 3).min(quarter).max(ARG_MAX)
}

/// Count a NULL-terminated user array of `char *` (`fs/exec.c::count`):
/// `EFAULT` for an unreadable slot.
///
/// The walk stops with `E2BIG` once `already + count` pointers alone fill
/// `limit`, where Linux counts on to `MAX_ARG_STRINGS` and only then fails
/// `bprm_stack_limits`; the two differ only for an array that would also
/// fault past that point (Linux: `EFAULT`).
///
/// `compat`: the array belongs to an i386 call, whose elements are 32-bit
/// `compat_uptr_t` (`get_user_arg_ptr` under `in_compat_syscall()`).
fn count_user_strarr(arr_ptr: u64, compat: bool, already: u64, limit: u64) -> Result<u64, i64> {
    if arr_ptr == 0 {
        // POSIX permits argv=NULL to mean "no args"; envp=NULL
        // similarly. Treat as empty rather than rejecting.
        return Ok(0);
    }
    let slot_len: u64 = if compat { 4 } else { 8 };
    let mut count = 0u64;
    loop {
        if (already + count + 1) * 8 >= limit {
            return Err(E2BIG);
        }
        let slot_ptr = arr_ptr.checked_add(count * slot_len).ok_or(EFAULT)?;
        let mut slot_bytes = [0u8; 8];
        // SAFETY: SMAP bracket inside copy_from_user.
        unsafe { copy_from_user(&mut slot_bytes[..slot_len as usize], slot_ptr) }
            .map_err(|_| EFAULT)?;
        if u64::from_le_bytes(slot_bytes) == 0 {
            return Ok(count);
        }
        count += 1;
    }
}

/// Copy the first `count` strings of a user `char *` array
/// (`fs/exec.c::copy_strings`). Each string, NUL included, is at most
/// `MAX_ARG_STRLEN` (else `E2BIG`); together they draw down `budget` (else
/// `E2BIG`); an unreadable slot or string is `EFAULT`.
fn copy_user_strarr(
    arr_ptr: u64,
    count: u64,
    compat: bool,
    budget: &mut u64,
) -> Result<alloc::vec::Vec<alloc::string::String>, i64> {
    let slot_len: u64 = if compat { 4 } else { 8 };
    let mut out = alloc::vec::Vec::new();
    out.try_reserve_exact(count as usize).map_err(|_| ENOMEM)?;
    for i in 0..count {
        let slot_ptr = arr_ptr.checked_add(i * slot_len).ok_or(EFAULT)?;
        let mut slot_bytes = [0u8; 8];
        // SAFETY: SMAP bracket inside copy_from_user.
        unsafe { copy_from_user(&mut slot_bytes[..slot_len as usize], slot_ptr) }
            .map_err(|_| EFAULT)?;
        // A slot nulled since the count is an unreadable string: EFAULT, as
        // Linux's `strnlen_user` on it reports.
        let element_ptr = u64::from_le_bytes(slot_bytes);
        let arg = copy_user_cstr_checked(element_ptr, MAX_ARG_STRLEN).map_err(|errno| {
            if errno == ENAMETOOLONG {
                E2BIG
            } else {
                errno
            }
        })?;
        *budget = budget.checked_sub(arg.len() as u64 + 1).ok_or(E2BIG)?;
        out.push(arg);
    }
    Ok(out)
}

/// An execve's `(argv, envp)`.
type ExecArgs = (
    alloc::vec::Vec<alloc::string::String>,
    alloc::vec::Vec<alloc::string::String>,
);

/// argv and envp of an execve, bounded as `do_execveat_common` bounds them:
/// count both arrays, reserve their pointers out of `limit`
/// (`bprm_stack_limits`: `(max(argc, 1) + envc) * sizeof(void *)`), then
/// copy the filename's, envp's and argv's strings out of what remains.
fn copy_exec_args(
    argv_ptr: u64,
    envp_ptr: u64,
    compat: bool,
    filename_len: usize,
    limit: u64,
) -> Result<ExecArgs, i64> {
    let argc = count_user_strarr(argv_ptr, compat, 0, limit)?;
    let envc = count_user_strarr(envp_ptr, compat, argc, limit)?;
    let ptr_size = (argc.max(1) + envc) * 8;
    if limit <= ptr_size {
        return Err(E2BIG);
    }
    // `copy_string_kernel(bprm->filename, bprm)`: AT_EXECFN's copy.
    let mut budget = (limit - ptr_size)
        .checked_sub(filename_len as u64 + 1)
        .ok_or(E2BIG)?;
    let envp = copy_user_strarr(envp_ptr, envc, compat, &mut budget)?;
    let argv = copy_user_strarr(argv_ptr, argc, compat, &mut budget)?;
    Ok((argv, envp))
}

/// Like `copy_user_path` but never applies the chroot rewrite. Used
/// by chroot(2) / pivot_root(2) themselves so the kernel sees the
/// literal target the caller typed.
fn copy_user_path_raw(ptr: u64, len: usize) -> Option<alloc::string::String> {
    if len == 0 || ptr == 0 || len > 4096 {
        return None;
    }
    let mut buf = alloc::vec![0u8; len];
    // SAFETY: ptr is a user VA; SMAP bracket inside copy_from_user.
    unsafe { copy_from_user(&mut buf, ptr) }.ok()?;
    alloc::string::String::from_utf8(buf).ok()
}

// ── SMAP-safe user-memory copy helpers ────────────────────────────
//
// Linux analogues: `arch/x86/include/asm/uaccess.h` `copy_from_user`
// / `copy_to_user`, which open a `user_access_begin` / `user_access_end`
// (STAC/CLAC) window around the actual memory transfer.
//
// NARF stance: the bulk transfers below go through
// `narf_arch::x86_64::smap::copy_user_guarded`, which brackets the
// copy with STAC/CLAC *and* arms the per-CPU recoverable probe so an
// unrecoverable fault mid-copy (#GP on a non-canonical address, #PF
// on a range a sibling thread munmap'd after validation) returns
// -EFAULT instead of panicking the kernel — Linux's exception-table
// fixup semantics. `smap::with_user_access` remains the sanctioned
// bracket for the small fixed-size accesses elsewhere. On non-x86_64
// targets the helpers degrade to a plain volatile copy because those
// architectures have no SMAP equivalent (and no probe wiring yet).
//
// Maximum single-call transfer: 16 MiB.  Larger requests are rejected
// with EINVAL (-22) so a malicious/buggy userspace cannot force a
// multi-gigabyte kernel allocation.

/// 16 MiB per-call cap.
pub(crate) const MAX_USER_COPY: usize = 16 * 1024 * 1024;

/// First address above the user half of the canonical VA space.
///
/// x86_64 splits at bit 47 (a user-half VA has bits 47..=63 all zero);
/// aarch64 splits at bit 48 (48-bit VA, bits 48..=63 all zero). So
/// `addr < USER_VA_LIMIT` is simultaneously the canonicality test and
/// the user/kernel-half test on each architecture. The highest legal
/// user byte is `USER_VA_LIMIT - 1`.
///
/// Linux analogue: `TASK_SIZE_MAX`, against which `__access_ok()`
/// (`include/asm-generic/access_ok.h`) tests `addr <= limit - size`.
#[cfg(not(target_arch = "aarch64"))]
pub(crate) const USER_VA_LIMIT: u64 = 1 << 47;
/// aarch64: `arch/arm64/include/asm/processor.h` sets `TASK_SIZE_MAX`
/// to `1 << VA_BITS`, 48-bit here.
#[cfg(target_arch = "aarch64")]
pub(crate) const USER_VA_LIMIT: u64 = 1 << 48;

/// Highest `ptr + len` Linux `__access_ok` admits (`TASK_SIZE_MAX`):
/// x86_64's `USER_PTR_MAX = TASK_SIZE_MAX = (1 << 47) - PAGE_SIZE`
/// (`arch/x86/include/asm/uaccess_64.h`, `arch/x86/kernel/cpu/common.c`,
/// `arch/x86/include/asm/page_64.h::task_size_max`, 4-level paging);
/// aarch64's `TASK_SIZE_MAX = 1 << VA_BITS = 1 << 48`
/// (`arch/arm64/include/asm/processor.h`,
/// `arch/arm64/include/asm/memory.h`). `__access_ok` admits
/// `addr + size <= limit` with no wrap (`include/asm-generic/access_ok.h`,
/// `arch/x86/include/asm/uaccess_64.h`), so null passes and faults at
/// the copy instead.
#[cfg(not(target_arch = "aarch64"))]
pub(crate) const ACCESS_OK_LIMIT: u64 = (1 << 47) - 4096;
#[cfg(target_arch = "aarch64")]
pub(crate) const ACCESS_OK_LIMIT: u64 = 1 << 48;

/// True when `a` is a canonical *user-half* address.
///
/// Only compiled with the `kernel-test` feature: the sole remaining
/// caller is the `kernel-test`-only bridge in
/// `validate_fanotify_copy_range`. The production range checks use
/// the end-based `ACCESS_OK_LIMIT` test instead, so an unconditional
/// definition is dead code in production builds.
#[cfg(feature = "kernel-test")]
#[inline]
fn in_user_half(a: u64) -> bool {
    a < USER_VA_LIMIT
}

/// True when `a` is canonical at all — user half (bits 47..=63 zero)
/// or kernel half (bits 47..=63 one). Bit 63 and bit 47 are PART of
/// the rule: an earlier version of this check masked bit 63 out and
/// only examined bits 48..=62, so the non-canonical shapes
///   0x8000_0000_0000_0000 (bit 63 set, middle bits clear) and
///   0x7FFF_8000_0000_0000 (bit 63 clear, middle bits set)
/// slipped through and the copy took a kernel #GP.
///
/// The production check is the end-based `ACCESS_OK_LIMIT` test,
/// which is strictly stronger; this laxer form exists only to keep
/// the `kernel-test` opt-in from ever admitting a hole-spanning
/// range.
#[cfg(feature = "kernel-test")]
#[inline]
fn canonical(a: u64) -> bool {
    let top = a >> 47; // bits 47..=63, 17 bits
    top == 0 || top == 0x1_FFFF
}

/// Scoped opt-in that lets the *calling task* pass kernel-half
/// pointers through [`validate_user_range`] for the duration of `f`.
///
/// The bypass it enables is compiled **only** into the `kernel-test`
/// build; in every production build this is an inlined no-op wrapper
/// and `validate_user_range` contains no path that accepts a kernel
/// address at all. The wrapper itself is unconditional because the
/// `abi_*_tests.rs` modules are compiled into every build of this
/// crate (they register into the `narf.tests` link section) and so
/// must always be able to name it.
///
/// Even in the test build the opt-in is deliberately narrow:
///
/// - it is **dynamically scoped**, not a build-wide switch, so every
///   one of the thousands of `kernel-test` cases that does not wrap
///   itself in it keeps exercising the production predicate — which
///   is what makes a negative test for a rejected kernel-half
///   destination possible at all; and
/// - it is **keyed on the CPU**, so a syscall issued concurrently on
///   any other CPU is still checked strictly.
///
/// Use it only where the kernel pointer is the *point* of the test
/// (a handler being unit-tested with a kernel scratch buffer standing
/// in for a user buffer). Never wrap an assertion about the check
/// itself in it.
#[inline]
pub(crate) fn with_kernel_buffers<R>(f: impl FnOnce() -> R) -> R {
    let _guard = kernel_buffers_guard();
    f()
}

/// RAII form of [`with_kernel_buffers`], for the in-kernel smokes that
/// are written as a bare `fn … -> TestResult` with early returns rather
/// than as a closure passed to a harness. Bind it to a named local
/// (`let _guard = …;`) at the top of the test: it closes on every exit
/// path, including the early ones.
#[inline]
pub(crate) fn kernel_buffers_guard() -> KernelBufferGuard {
    KernelBufferGuard {
        #[cfg(feature = "kernel-test")]
        _scope: kernel_buf_scope::KernelBufScope::new(),
    }
}

/// See [`kernel_buffers_guard`]. Outside `kernel-test` this is a
/// zero-sized nothing and `validate_user_range` has no bypass at all.
pub(crate) struct KernelBufferGuard {
    #[cfg(feature = "kernel-test")]
    _scope: kernel_buf_scope::KernelBufScope,
}

#[cfg(feature = "kernel-test")]
pub(crate) mod kernel_buf_scope {
    use core::sync::atomic::{AtomicU32, Ordering};

    /// Nesting depth of the opt-in, per CPU.
    ///
    /// Keyed on the CPU rather than the task id on purpose. The scope
    /// describes *a block of code*, and an in-kernel smoke runs that
    /// block straight through with no `.await` — so the syscalls it
    /// issues run on the same CPU. Task-keying looked tighter but was
    /// wrong: several smokes call `set_task()` *inside* the block, and
    /// a scope keyed on the id read at entry silently stopped applying
    /// the moment the test changed it. A CPU that is not running the
    /// block has depth 0 and gets the production predicate.
    static DEPTH: [AtomicU32; narf_lib::percpu::MAX_CPUS] =
        [const { AtomicU32::new(0) }; narf_lib::percpu::MAX_CPUS];

    /// RAII guard. While alive, `validate_user_range` accepts canonical
    /// kernel-half ranges *on the CPU that created it*.
    pub(crate) struct KernelBufScope {
        cpu: usize,
    }

    impl KernelBufScope {
        /// Open the scope on the calling CPU.
        pub(crate) fn new() -> Self {
            let cpu = narf_lib::percpu::current_cpu();
            DEPTH[cpu].fetch_add(1, Ordering::AcqRel);
            Self { cpu }
        }
    }

    impl Drop for KernelBufScope {
        fn drop(&mut self) {
            DEPTH[self.cpu].fetch_sub(1, Ordering::AcqRel);
        }
    }

    /// Is a scope open on the calling CPU?
    #[inline]
    pub(crate) fn active() -> bool {
        DEPTH[narf_lib::percpu::current_cpu()].load(Ordering::Acquire) != 0
    }
}

/// Validate that `[ptr, ptr + len)` is a plausible *user-space* range,
/// in Linux `__access_ok`'s exact shape: `ptr + len` must not wrap and
/// must stay at or below `ACCESS_OK_LIMIT` (`TASK_SIZE_MAX`).
///
/// Rejects:
/// - `len > MAX_USER_COPY` → EINVAL
/// - Integer overflow of `ptr + len` → EFAULT
/// - An end address above `ACCESS_OK_LIMIT` — past the user half into
///   the canonical hole or the kernel half, or past the last admissible
///   user byte — → EFAULT.
///
/// Null passes, exactly as in Linux: `__access_ok(NULL, size)` is true
/// for any `size <= TASK_SIZE_MAX`, and the fault-guarded copy then
/// reports `EFAULT` for a nonzero length (or succeeds for length 0).
/// The old explicit null rejection is gone on purpose: every caller
/// funnels into a fault-guarded copy, so a null range is never
/// dereferenced directly.
///
/// Checking the end matters twice over. A canonical user-half base
/// whose `len` pushes the range across the user-half ceiling would
/// walk the kernel copy into the canonical hole — a mid-`rep movsb`
/// **#GP**, not #PF, because non-canonical linear addresses are the
/// one data-access fault x86_64 reports as #GP (stress-ng --vma's
/// randomized write() buffers hit exactly this). And a base one byte
/// below the limit with a large `len` would otherwise put all but the
/// first byte of the transfer in the kernel half.
///
/// # Why the kernel half must be rejected here
///
/// SMAP does **not** enforce this boundary, and a prior version of
/// this comment claimed it did. SMAP faults a CPL-0 access to a page
/// whose PTE has `U=1` while `EFLAGS.AC` is clear; it says nothing
/// about a kernel page (`U=0`), and `copy_user_guarded` runs the whole
/// `rep movsb` inside a `STAC`/`CLAC` bracket, which disables SMAP for
/// the duration regardless. A mapped kernel-half destination is
/// therefore written *silently* — no #PF, no #GP — the guarded copy's
/// fault path never fires and the caller is handed `Ok(())`. Without
/// the check below, every syscall that copies a caller-supplied length
/// of caller-influenced bytes to a caller-supplied address is an
/// arbitrary-kernel-write primitive (`bpf(BPF_OBJ_GET_INFO_BY_FD)` on
/// a loaded BTF blob was the demonstrated gadget).
///
/// Linux analogue: `__access_ok()` in `include/asm-generic/access_ok.h`
/// — `(size <= TASK_SIZE_MAX) && (addr <= TASK_SIZE_MAX - size)` — which
/// likewise confines both ends of the range to the user half rather
/// than deferring to hardware.
#[inline]
pub(crate) fn validate_user_range(ptr: u64, len: usize) -> Result<(), u64> {
    if len > MAX_USER_COPY {
        return Err(EINVAL as u64);
    }
    // Reject integer overflow of the range end. Null passes here, as in
    // Linux — the fault-guarded copy reports EFAULT for a nonzero null
    // range and succeeds for a zero-length one.
    let Some(end) = ptr.checked_add(len as u64) else {
        return Err(EFAULT as u64);
    };
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    {
        if end > ACCESS_OK_LIMIT {
            // The kernel-test opt-in is the only way past this, and it
            // still demands a canonical range in ONE half so a test
            // buffer can never be handed a hole-spanning transfer.
            // `last` is the range's final byte for that check.
            #[cfg(feature = "kernel-test")]
            {
                let last = if len > 0 { end - 1 } else { ptr };
                if kernel_buf_scope::active()
                    && canonical(ptr)
                    && canonical(last)
                    && (ptr >> 63) == (last >> 63)
                {
                    return Ok(());
                }
            }
            return Err(EFAULT as u64);
        }
    }
    Ok(())
}

/// Copy `len` bytes from userspace address `src_uptr` into the
/// kernel-owned slice `dst`.
///
/// Opens the SMAP window (`STAC`) for the duration of the transfer,
/// then closes it (`CLAC`). On non-x86_64 targets the bracket is a
/// no-op.
///
/// Returns `Ok(())` on success or `Err(errno)` on validation failure.
/// The caller converts the errno to a negative `SyscallReturn::ok` value.
///
/// # Safety
/// - The caller's address space must match the AS that mapped `src_uptr`.
/// - Must not be called from IRQ context.
#[cfg_attr(debug_assertions, track_caller)]
pub(crate) unsafe fn copy_from_user(dst: &mut [u8], src_uptr: u64) -> Result<(), u64> {
    // SAFETY: the slice retains an exclusive writable destination for the copy.
    unsafe { copy_raw_from_user(dst.as_mut_ptr(), src_uptr, dst.len()) }
}

/// Guarded copy into retained kernel RAM, which need not be initialized yet.
/// Success initializes every requested byte; a fault may leave only a prefix
/// initialized, and the caller must not publish that destination as complete.
///
/// # Safety
/// `dst` must retain `len` exclusively writable bytes, disjoint from the source.
/// The active address space must be that of the source; IRQ context is forbidden.
#[cfg_attr(debug_assertions, track_caller)]
pub(crate) unsafe fn copy_raw_from_user(
    dst: *mut u8,
    src_uptr: u64,
    len: usize,
) -> Result<(), u64> {
    validate_user_range(src_uptr, len)?;
    narf_lib::context::might_fault();
    let src = src_uptr as *const u8;
    // SAFETY: dst retains writable kernel RAM; src is range-validated; the
    // guarded copy opens the SMAP bracket itself and catches any
    // unrecoverable fault (#GP non-canonical, #PF on an address a
    // racing munmap just removed from the AS) as Err instead of a
    // kernel panic — Linux's extable-fixup -EFAULT semantics.
    #[cfg(target_arch = "x86_64")]
    // SAFETY: Valid memory or trusted environment
    unsafe {
        narf_arch::x86_64::smap::copy_user_guarded(dst, src, len)
            .map_err(|_remaining| EFAULT as u64)?;
    }
    // SAFETY: dst retains writable kernel RAM; src is range-validated; the
    // guarded copy catches any unrecoverable EL1 data abort (a validated-
    // but-unmapped user page, or a racing munmap) as Err instead of a
    // kernel panic — Linux's arm64 uaccess extable-fixup -EFAULT semantics.
    // A legitimately-healable fault (demand page / stack grow / COW) heals
    // in the data-abort handler first and the copy resumes transparently.
    #[cfg(target_arch = "aarch64")]
    // SAFETY: Valid memory or trusted environment
    unsafe {
        narf_arch::aarch64::uaccess::copy_user_guarded(dst, src, len)
            .map_err(|_remaining| EFAULT as u64)?;
    }
    // SAFETY: any other target — plain volatile read of each in-range user
    // byte (no fault-fixup surface implemented there).
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    // SAFETY: Valid memory or trusted environment
    unsafe {
        for i in 0..len {
            core::ptr::write(dst.add(i), core::ptr::read_volatile(src.add(i)));
        }
    }
    Ok(())
}

/// Atomically compare-and-exchange the 32-bit word at userspace address
/// `uptr`.
///
/// Returns the word actually observed: equal to `old` means the exchange
/// happened, anything else means it did not and the caller recomputes and
/// retries. `Err(EFAULT)` mirrors Linux's extable fixup — the address was
/// validated but faulted unrecoverably anyway (a sibling thread `munmap`ed
/// it mid-operation).
///
/// This exists because a user-word read-modify-write performed as
/// `copy_from_user` + compute + `copy_to_user` is not one operation: two
/// CPUs interleaving inside that window each write back a value derived
/// from the same stale load, and one update is lost. Linux performs the
/// `FUTEX_WAKE_OP` arithmetic with a single locked instruction for exactly
/// this reason (`arch/x86/include/asm/futex.h`,
/// `arch/arm64/include/asm/futex.h`).
///
/// `uptr` must be 4-byte aligned — callers get that from `get_futex_key`,
/// which rejects a skewed address with `EINVAL` before reaching here.
///
/// # Safety
/// - The caller's address space must match the AS that mapped `uptr`.
/// - Must not be called from IRQ context.
#[cfg_attr(debug_assertions, track_caller)]
pub(crate) unsafe fn cmpxchg_user_u32(uptr: u64, old: u32, new: u32) -> Result<u32, u64> {
    validate_user_range(uptr, 4)?;
    if uptr % 4 != 0 {
        // Unreachable via the futex paths (alignment is checked at syscall
        // entry), but an unaligned `ldxr` is an alignment fault on aarch64
        // rather than a slow split access, so refuse rather than trap.
        return Err(EINVAL as u64);
    }
    narf_lib::context::might_fault();
    let ptr = uptr as *mut u32;
    #[cfg(target_arch = "x86_64")]
    // SAFETY: range- and alignment-validated user pointer; the guarded
    // cmpxchg opens the SMAP bracket itself and catches an unrecoverable
    // fault as Err instead of a kernel panic.
    unsafe {
        narf_arch::x86_64::smap::cmpxchg_user_guarded(ptr, old, new).map_err(|()| EFAULT as u64)
    }
    #[cfg(target_arch = "aarch64")]
    // SAFETY: as above, via the EL1 exclusive-monitor sequence.
    unsafe {
        narf_arch::aarch64::uaccess::cmpxchg_user_guarded(ptr, old, new).map_err(|()| EFAULT as u64)
    }
    // SAFETY: any other target — no fault-fixup surface is implemented
    // there, so fall back to a plain atomic on the mapped user word.
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    unsafe {
        let a = &*(ptr as *const core::sync::atomic::AtomicU32);
        Ok(
            match a.compare_exchange(
                old,
                new,
                core::sync::atomic::Ordering::SeqCst,
                core::sync::atomic::Ordering::SeqCst,
            ) {
                Ok(v) => v,
                Err(v) => v,
            },
        )
    }
}

/// A zeroed kernel buffer of `len` bytes to stage a user copy in. A length
/// the heap cannot serve is -ENOMEM to the caller, as a failed `kvmalloc` is
/// on Linux; `vec![0u8; len]` would end in the kernel's allocation-error
/// path. The caller clamps `len` to what the call can transfer.
pub(crate) fn try_zeroed_staging(len: usize) -> Result<alloc::vec::Vec<u8>, i64> {
    let mut staging = alloc::vec::Vec::new();
    staging.try_reserve_exact(len).map_err(|_| ENOMEM)?;
    staging.resize(len, 0);
    Ok(staging)
}

/// Allocate a kernel `Vec<u8>` of `len` bytes and fill it from userspace
/// address `src_uptr`.
///
/// Validates `len <= MAX_USER_COPY` (EINVAL) and pointer canonicality
/// (EFAULT) *before* the allocation, so an oversized user-supplied length
/// never reaches the heap allocator.  This is the correct helper to use
/// whenever a syscall would otherwise `vec![0u8; len]` and then call
/// `copy_from_user` — the two steps are merged here so the ordering
/// cannot be violated per call site.
///
/// # Safety
/// Same as `copy_from_user`.
#[cfg_attr(debug_assertions, track_caller)]
pub(crate) unsafe fn copy_from_user_vec(
    src_uptr: u64,
    len: usize,
) -> Result<alloc::vec::Vec<u8>, u64> {
    validate_user_range(src_uptr, len)?;
    // Fallible: a large user buffer under memory pressure is -ENOMEM to the
    // caller, not a kernel panic (`vec!` aborts; observed on a 4 GiB soak,
    // a 1 MiB `send` copy in `sys_socket_send`).
    let mut buf = alloc::vec::Vec::new();
    if buf.try_reserve_exact(len).is_err() {
        return Err(ENOMEM as u64);
    }
    buf.resize(len, 0u8);
    // SAFETY: validated above; SMAP bracket inside copy_from_user.
    unsafe { copy_from_user(&mut buf, src_uptr) }?;
    Ok(buf)
}

/// Copy `len` bytes from the kernel-owned slice `src` into userspace
/// address `dst_uptr`.
///
/// Mirror of [`copy_from_user`] for the write direction.
///
/// # Safety
/// Same as `copy_from_user`.
#[cfg_attr(debug_assertions, track_caller)]
pub(crate) unsafe fn copy_to_user(dst_uptr: u64, src: &[u8]) -> Result<(), u64> {
    // SAFETY: the borrowed source remains live for the complete guarded copy.
    unsafe { copy_raw_to_user(dst_uptr, src.as_ptr(), src.len()) }
}

/// Guarded copy from retained RAM which may be externally modified.
///
/// # Safety
/// `src` must retain at least `len` readable bytes for the duration of the
/// copy. Destination must obey copy_to_user's user-access contract. No Rust
/// reference may alias externally mutable source bytes during the copy.
#[cfg_attr(debug_assertions, track_caller)]
pub(crate) unsafe fn copy_raw_to_user(
    dst_uptr: u64,
    src: *const u8,
    len: usize,
) -> Result<(), u64> {
    validate_user_range(dst_uptr, len)?;
    narf_lib::context::might_fault();
    let dst = dst_uptr as *mut u8;
    // SAFETY: src is a live kernel slice; dst is range-validated; the
    // guarded copy opens the SMAP bracket itself and catches any
    // unrecoverable fault as Err — see copy_from_user.
    #[cfg(target_arch = "x86_64")]
    // SAFETY: Valid memory or trusted environment
    unsafe {
        narf_arch::x86_64::smap::copy_user_guarded(dst, src, len)
            .map_err(|_remaining| EFAULT as u64)?;
    }
    // SAFETY: src is a live kernel slice; dst is range-validated; the
    // guarded copy catches any unrecoverable EL1 data abort as Err — see
    // copy_from_user. Healable faults heal first and the copy resumes.
    #[cfg(target_arch = "aarch64")]
    // SAFETY: Valid memory or trusted environment
    unsafe {
        narf_arch::aarch64::uaccess::copy_user_guarded(dst, src, len)
            .map_err(|_remaining| EFAULT as u64)?;
    }
    // SAFETY: any other target — plain volatile write of each in-range user
    // byte (no fault-fixup surface implemented there).
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    // SAFETY: Valid memory or trusted environment
    unsafe {
        for i in 0..len {
            core::ptr::write_volatile(dst.add(i), core::ptr::read_volatile(src.add(i)));
        }
    }
    Ok(())
}

// Linux MS_* flag bits — userspace passes them in arg5.
//
// MS_RDONLY, MS_NODEV and MS_NOEXEC become the mount's `MNT_*` set and are
// enforced (`mnt_want_write`, `may_open`'s device arm, `do_open_execat`).
// MS_NOSUID is enforced too: `bprm_fill_uid` consults it (`mnt_may_suid`)
// before honouring a set-user-ID / set-group-ID bit. The atime policy
// (MS_NOATIME / MS_NODIRATIME / MS_RELATIME / MS_STRICTATIME) is recorded on
// the mount, reported through mountinfo and statmount, and applied when a file
// is read (`narf_filesystem::atime`).
const MS_RDONLY: u64 = 1 << 0;
const MS_NOSUID: u64 = 1 << 1;
const MS_NODEV: u64 = 1 << 2;
const MS_NOEXEC: u64 = 1 << 3;
const MS_SYNCHRONOUS: u64 = 1 << 4;
const MS_REMOUNT: u64 = 1 << 5;
const MS_MANDLOCK: u64 = 1 << 6;
const MS_DIRSYNC: u64 = 1 << 7;
const MS_NOSYMFOLLOW: u64 = 1 << 8;
const MS_NOATIME: u64 = 1 << 10;
const MS_NODIRATIME: u64 = 1 << 11;
const MS_STRICTATIME: u64 = 1 << 24;
const MS_LAZYTIME: u64 = 1 << 25;
const MS_I_VERSION: u64 = 1 << 23;
const MS_SILENT: u64 = 1 << 15;
const MS_POSIXACL: u64 = 1 << 16;
const MS_BIND: u64 = 1 << 12;
const MS_MOVE: u64 = 1 << 13;
const MS_REC: u64 = 1 << 14;
// Mount-propagation flags. When any of these is set, Linux `mount(2)` ONLY
// changes the propagation type of the mount already at `target` — source,
// fstype and data are ignored and nothing new is mounted (`do_change_type`).
const MS_UNBINDABLE: u64 = 1 << 17;
const MS_PRIVATE: u64 = 1 << 18;
const MS_SLAVE: u64 = 1 << 19;
const MS_SHARED: u64 = 1 << 20;
const MS_PROPAGATION: u64 = MS_UNBINDABLE | MS_PRIVATE | MS_SLAVE | MS_SHARED;
const MS_RELATIME: u64 = 1 << 21;

// Wave-71: Linux MNT_* flags for umount2(2).
const MNT_FORCE: u64 = 1 << 0;
const MNT_DETACH: u64 = 1 << 1;
const MNT_EXPIRE: u64 = 1 << 2;
const UMOUNT_NOFOLLOW: u64 = 1 << 3;

/// Linux x86_64 `struct statfs` (fs/statfs). The FIRST field is `f_type`,
/// the filesystem super-magic — programs like elogind statfs a path and check
/// `f_type == CGROUP2_SUPER_MAGIC` to detect an already-mounted cgroup2. The
/// previous shape here was a `statvfs` (started with `f_bsize`), so `f_type`
/// read back as a block size and every magic check failed. 15 × u64 = 120 B.
#[repr(C)]
#[derive(Default)]
struct StatfsBuf {
    f_type: u64,    // filesystem super-magic
    f_bsize: u64,   // block size in bytes
    f_blocks: u64,  // total blocks
    f_bfree: u64,   // free blocks
    f_bavail: u64,  // free blocks available to non-root
    f_files: u64,   // total inodes
    f_ffree: u64,   // free inodes
    f_fsid: u64,    // fs id (two int32; unused → 0)
    f_namelen: u64, // max filename length
    f_frsize: u64,  // fragment size
    f_flags: u64,   // ST_* mount flags
    f_spare0: u64,
    f_spare1: u64,
    f_spare2: u64,
    f_spare3: u64,
}

/// `fs/statfs.c::calculate_f_flags`: `ST_VALID`, the `ST_*` twin of each
/// `MNT_*` restriction and atime mode the mount carries (`flags_by_mnt`), and
/// the superblock's synchronous, mandatory-lock and read-only state
/// (`flags_by_sb`). `mnt` is the mount's effective `MNT_*` set, `sb` its
/// superblock's `SB_*` set.
fn statfs_f_flags(mnt: u64, sb: u64) -> u64 {
    use narf_filesystem::{mnt_flags, sb_flags};
    const ST_RDONLY: u64 = 0x0001;
    const ST_NOSUID: u64 = 0x0002;
    const ST_NODEV: u64 = 0x0004;
    const ST_NOEXEC: u64 = 0x0008;
    const ST_SYNCHRONOUS: u64 = 0x0010;
    const ST_VALID: u64 = 0x0020;
    const ST_MANDLOCK: u64 = 0x0040;
    const ST_NOATIME: u64 = 0x0400;
    const ST_NODIRATIME: u64 = 0x0800;
    const ST_RELATIME: u64 = 0x1000;
    const ST_NOSYMFOLLOW: u64 = 0x2000;
    let mut flags = ST_VALID;
    for (mnt_bit, st) in [
        (mnt_flags::READONLY, ST_RDONLY),
        (mnt_flags::NOSUID, ST_NOSUID),
        (mnt_flags::NODEV, ST_NODEV),
        (mnt_flags::NOEXEC, ST_NOEXEC),
        (mnt_flags::NOATIME, ST_NOATIME),
        (mnt_flags::NODIRATIME, ST_NODIRATIME),
        (mnt_flags::RELATIME, ST_RELATIME),
        (mnt_flags::NOSYMFOLLOW, ST_NOSYMFOLLOW),
    ] {
        if mnt & mnt_bit != 0 {
            flags |= st;
        }
    }
    for (sb_bit, st) in [
        (sb_flags::SYNCHRONOUS, ST_SYNCHRONOUS),
        (sb_flags::MANDLOCK, ST_MANDLOCK),
        (sb_flags::RDONLY, ST_RDONLY),
    ] {
        if sb & sb_bit != 0 {
            flags |= st;
        }
    }
    flags
}

/// `statfs`'s `f_fsid` of the filesystem `fs`, whose files have the `st_dev`
/// `dev`: `u64_to_fsid(huge_encode_dev(sb->s_dev))`, which is encoded as `st_dev`
/// is, unless the filesystem derives its own.
pub(crate) fn fsid_of(fs: &dyn narf_filesystem::FsInstance, dev: u64) -> u64 {
    fs.statfs_fsid().unwrap_or(dev)
}

/// Errors are POSITIVE errnos. The destination is only touched after the
/// filesystem answered — `user_statfs`/`fd_statfs` run `vfs_statfs` first and
/// `copy_to_user` last — so a bad `buf` never hides a lookup error. `path` is
/// that of the file itself, in host coordinates.
fn fill_statfs_for_path(path: &str, buf_ptr: u64) -> Result<(), i64> {
    // `statfs_by_dentry`: the superblock behind `path` answers. Its
    // `->statfs` reports `sb->s_magic` as `f_type` — `FsInstance::magic`,
    // which callers detect the filesystem by (elogind's CGROUP2_SUPER_MAGIC
    // at /sys/fs/cgroup, sd-device's SYSFS_MAGIC) — and the capacity numbers.
    let fs = match current_fs_arc_at(path) {
        Some(fs) => fs,
        None => return Err(ENOENT),
    };
    let fs_stat = match poll_blocking(fs.statfs()) {
        Some(Ok(stat)) => stat,
        Some(Err(error)) => return Err(copy_fs_errno(error)),
        None => return Err(EIO),
    };
    let f_bsize = u64::from(fs_stat.block_size);
    // `if (retval == 0 && buf->f_frsize == 0) buf->f_frsize = buf->f_bsize;`
    let f_frsize = match fs_stat.fragment_size {
        0 => f_bsize,
        fragment_size => u64::from(fragment_size),
    };
    // `vfs_statfs`: `buf->f_flags = calculate_f_flags(path->mnt)`.
    let f_flags = statfs_f_flags(
        current_mount_flags_at(path),
        narf_filesystem::sb_flags::of(&fs),
    );
    let dev = stat_ino_path_dir_aware(path).map_or(0, |stat| stat.5.dev);
    let f_fsid = fsid_of(&*fs, dev);
    let stat = StatfsBuf {
        f_type: fs.magic(),
        f_fsid,
        f_bsize,
        f_blocks: fs_stat.blocks,
        f_bfree: fs_stat.blocks_free,
        f_bavail: fs_stat.blocks_available,
        f_files: fs_stat.files,
        f_ffree: fs_stat.files_free,
        f_namelen: u64::from(fs_stat.name_len),
        f_frsize,
        f_flags,
        ..Default::default()
    };
    // Copy the statfs struct to user space under the SMAP bracket.
    // SAFETY: StatfsBuf is repr(C) of fifteen u64s with no padding; transmuting
    // it to a `[u8; size_of::<StatfsBuf>()]` reinterprets its bytes 1:1.
    let bytes: [u8; core::mem::size_of::<StatfsBuf>()] = unsafe { core::mem::transmute(stat) };
    // A NULL destination is -EFAULT like any other unwritable one.
    if buf_ptr == 0 {
        return Err(EFAULT);
    }
    // SAFETY: `buf_ptr` is the user statfs buffer (non-zero, checked above);
    // copy_to_user range-validates it and SMAP-brackets the write of `bytes`.
    unsafe { copy_to_user(buf_ptr, &bytes) }.map_err(|_| EFAULT)
}

// Per-task mount namespace table. Entries appear when a task calls
// unshare(CLONE_NEWNS) or is created with clone(CLONE_NEWNS); absent entries
// fall back to the global VfsRegistry.
static TASK_MOUNT_NS: narf_lib::sync::IrqSafeSpinLock<
    Option<alloc::collections::BTreeMap<u64, alloc::sync::Arc<narf_filesystem::MountNamespace>>>,
> = narf_lib::sync::IrqSafeSpinLock::new(None);
static TASK_MOUNT_NS_COUNT: core::sync::atomic::AtomicUsize =
    core::sync::atomic::AtomicUsize::new(0);

fn task_mount_ns_init() {
    let mut g = TASK_MOUNT_NS.lock();
    if g.is_none() {
        *g = Some(alloc::collections::BTreeMap::new());
    }
}

/// Look up the calling task's mount namespace. None means the task
/// shares the global registry (the default).
pub fn current_mount_namespace() -> Option<alloc::sync::Arc<narf_filesystem::MountNamespace>> {
    // The initial namespace is overwhelmingly the common case. Linux keeps
    // the namespace pointer directly in task state; avoid bouncing NARF's
    // compatibility side-table lock while that table is globally empty.
    if TASK_MOUNT_NS_COUNT.load(core::sync::atomic::Ordering::Acquire) == 0 {
        return None;
    }
    let task = current_task_id();
    if crate::umh::walks_as_kernel(task) {
        return None;
    }
    let g = TASK_MOUNT_NS.lock();
    g.as_ref().and_then(|m| m.get(&task).cloned())
}

/// Copy the calling task's mount namespace for `unshare(CLONE_NEWNS)` or
/// `clone(CLONE_NEWNS)`, owned by `owner`.
///
/// `copy_mnt_ns(flags, ns, user_ns, new_fs)` records `new_ns->user_ns =
/// get_user_ns(user_ns)`, and `user_ns` is the NEW credential's namespace:
/// `unshare_nsproxy_namespaces` passes `new_cred->user_ns` and
/// `copy_namespaces` passes `task_cred_xxx(tsk, user_ns)` — the child's
/// credential, which `copy_creds` has already bound to a CLONE_NEWUSER
/// namespace. That owner is what `may_mount`'s CAP_SYS_ADMIN test is
/// measured against, so the caller names it rather than this helper reading
/// the copying task's: for a clone the copier is the parent, whose
/// credential is the wrong one.
pub(crate) fn snapshot_current_mount_namespace(
    owner: Option<alloc::sync::Arc<dyn narf_filesystem::NsOwner>>,
) -> alloc::sync::Arc<narf_filesystem::MountNamespace> {
    current_mount_namespace()
        .map(|ns| ns.snapshot_owned_by(owner.clone()))
        .unwrap_or_else(|| narf_filesystem::MountNamespace::snapshot_global_owned_by(owner))
}

/// The creating task's user namespace as an opaque namespace owner, for any
/// namespace type whose struct lives below this layer (mount, cgroup).
/// `None` means the initial user namespace, which is also the answer in
/// builds without the `container` feature — there are no user namespaces
/// there, so every mount namespace is the host's.
pub(crate) fn ns_owner_for(task: u64) -> Option<alloc::sync::Arc<dyn narf_filesystem::NsOwner>> {
    #[cfg(feature = "container")]
    {
        crate::namespaces::user_ns_of(task)
            .map(|ns| ns as alloc::sync::Arc<dyn narf_filesystem::NsOwner>)
    }
    #[cfg(not(feature = "container"))]
    {
        let _ = task;
        None
    }
}

pub(crate) fn clear_current_mount_namespace_for_test() {
    remove_mount_namespace(current_task_id());
}

/// Test hook — ABI smokes share one kernel image, so reset every task's
/// namespace rather than relying on whichever task-id lookup a prior test
/// left installed.
#[doc(hidden)]
pub fn __test_mount_namespaces_reset() {
    *TASK_MOUNT_NS.lock() = Some(alloc::collections::BTreeMap::new());
    TASK_MOUNT_NS_COUNT.store(0, core::sync::atomic::Ordering::Release);
}

/// Run `resolve` on the filesystem that `path` leads to, with the directory to
/// start from and the way from there. That is the root of the mount and all of
/// the way on it, or where the walk of a [`CheckedPath`] ended and its last
/// component.
pub(crate) fn current_resolve_absolute<R, F>(path: &str, resolve: F) -> Option<R>
where
    F: FnOnce(
        &dyn narf_filesystem::FsInstance,
        alloc::sync::Arc<narf_filesystem::Dentry>,
        &str,
    ) -> R,
{
    if let Some(place) = checked_path::place_of(path) {
        return place.resolve(|fs, dir, name, _| resolve(fs, dir, name));
    }
    if let Some(ns) = current_mount_namespace() {
        ns.resolve_absolute_with_root(path, resolve)
    } else {
        narf_filesystem::registry().resolve_absolute_with_root(path, resolve)
    }
}

/// [`current_resolve_absolute_with_root_identity`] that goes on from where the
/// walk of `path` ended, as [`current_resolve_absolute`] does.
fn current_resolve_walked_with_root_identity<R, F>(path: &str, resolve: F) -> Option<R>
where
    F: FnOnce(
        &dyn narf_filesystem::FsInstance,
        alloc::sync::Arc<narf_filesystem::Dentry>,
        &str,
        (u64, bool),
    ) -> R,
{
    match checked_path::place_of(path) {
        Some(place) => place.resolve(resolve),
        None => current_resolve_absolute_with_root_identity(path, resolve),
    }
}

// Linux fs/exec.c::do_open_execat retains the file's selected f_path;
// local reference HEAD b90c984d615e8ce2af96f5b1411a962d83fed2ad. Select
// the root, inode lookup context and mount facts from one routing snapshot.
pub(crate) fn current_resolve_absolute_with_root_identity<R, F>(path: &str, resolve: F) -> Option<R>
where
    F: FnOnce(
        &dyn narf_filesystem::FsInstance,
        alloc::sync::Arc<narf_filesystem::Dentry>,
        &str,
        (u64, bool),
    ) -> R,
{
    if let Some(ns) = current_mount_namespace() {
        ns.resolve_absolute_with_root_identity(path, resolve)
    } else {
        narf_filesystem::registry().resolve_absolute_with_root_identity(path, resolve)
    }
}

/// Namespace-aware `resolve_parent_absolute`. Every directory-MUTATION
/// syscall must go through this rather than `registry()` directly, or a task
/// in a private mount namespace can create a file it cannot then rename or
/// unlink — see `MountNamespace::resolve_parent_absolute`.
pub(crate) fn current_resolve_parent_absolute<R, F>(path: &str, f: F) -> Option<R>
where
    F: FnOnce(
        &dyn narf_filesystem::FsInstance,
        alloc::sync::Arc<dyn narf_filesystem::DirOps>,
        &str,
    ) -> R,
{
    if let Some(place) = checked_path::parent_place_of(path) {
        let (dir, name) = place.parent()?;
        return Some(f(place.fs(), dir, name));
    }
    if let Some(ns) = current_mount_namespace() {
        ns.resolve_parent_absolute(path, f)
    } else {
        narf_filesystem::registry().resolve_parent_absolute(path, f)
    }
}

pub(crate) fn current_fs_arc_at(
    path: &str,
) -> Option<alloc::sync::Arc<dyn narf_filesystem::FsInstance>> {
    if let Some(place) = checked_path::place_of(path) {
        return Some(place.mount_fs());
    }
    if let Some(ns) = current_mount_namespace() {
        ns.fs_arc_at(path)
    } else {
        narf_filesystem::registry().fs_arc_at(path)
    }
}

/// [`current_fs_arc_at`]'s mount's `mnt_devname`.
pub(crate) fn current_mount_devname_at(path: &str) -> Option<alloc::string::String> {
    if let Some(ns) = current_mount_namespace() {
        ns.mount_devname_at(path)
    } else {
        narf_filesystem::registry().mount_devname_at(path)
    }
}

pub(crate) fn current_mount_list() -> alloc::vec::Vec<alloc::string::String> {
    current_mount_namespace()
        .map(|ns| ns.list())
        .unwrap_or_else(|| narf_filesystem::registry().list())
}

/// `__do_loopback` in the caller's mount namespace — see
/// [`narf_filesystem::VfsRegistry::clone_mount_tree`].
pub(crate) fn current_clone_mount_tree(
    path: &str,
    recursive: bool,
    purpose: narf_filesystem::propagation::CloneFor,
) -> Result<alloc::vec::Vec<narf_filesystem::propagation::TreeMount>, narf_filesystem::FsError> {
    let path = if path == "/" {
        path
    } else {
        path.trim_end_matches('/')
    };
    if let Some(ns) = current_mount_namespace() {
        ns.clone_mount_tree(path, recursive, purpose)
    } else {
        narf_filesystem::registry().clone_mount_tree(path, recursive, purpose)
    }
}

/// Attach a tree of mounts, root first, on top at `path` (`graft_tree`).
pub(crate) fn current_mount_tree_on_top(
    authority: &narf_capabilities::Cap<narf_filesystem::MountPoint, narf_capabilities::Grant>,
    path: &str,
    tree: alloc::vec::Vec<narf_filesystem::propagation::TreeMount>,
) -> Result<(), narf_filesystem::FsError> {
    if let Some(ns) = current_mount_namespace() {
        ns.mount_tree_on_top(authority, path, tree)
    } else {
        narf_filesystem::registry().mount_tree_on_top(authority, path, tree)
    }
    .map(|_| ())
}

/// `do_set_group` in the caller's mount namespace.
pub(crate) fn current_share_mount_group(
    from: &str,
    to: &str,
) -> Result<(), narf_filesystem::FsError> {
    if let Some(ns) = current_mount_namespace() {
        ns.share_group(from, to)
    } else {
        narf_filesystem::registry().share_group(from, to)
    }
}

/// `MNT_DETACH`: detach the topmost mount at `path` with every mount below
/// it.
fn current_unmount_tree(path: &str) -> Result<(), narf_filesystem::FsError> {
    if let Some(ns) = current_mount_namespace() {
        ns.unmount_tree(path)
    } else {
        narf_filesystem::registry().unmount_tree(path)
    }
}

/// `propagate_mount_busy`: whether unmounting the mount at `target` would
/// take a copy of it, on a mount its parent propagates to, that is in use — a
/// task of that namespace has its cwd or root there, or a file was opened
/// through it.
fn propagated_unmount_busy(target: &str) -> bool {
    let own = current_mount_namespace();
    let copies = match own.as_ref() {
        Some(ns) => ns.propagated_unmounts(target),
        None => narf_filesystem::registry().propagated_unmounts(target),
    };
    if copies.is_empty() {
        return false;
    }
    let structs = fs_structs_by_table();
    let mut ids = alloc::collections::BTreeSet::new();
    // The copies in one table come one after the other.
    let mut used: Option<(usize, alloc::collections::BTreeSet<u64>)> = None;
    for copy in &copies {
        let ns = if copy.own {
            own.as_ref()
        } else {
            copy.namespace.as_ref()
        };
        let table = match ns {
            Some(ns) => ns.store(),
            None => narf_filesystem::registry(),
        };
        let key = mount_table_key(table);
        if used.as_ref().is_none_or(|(of, _)| *of != key) {
            used = Some((key, task_dir_mounts(table, structs.get(&key))));
        }
        if (used.as_ref()).is_some_and(|(_, used)| is_task_dir_mount(table, used, copy.id)) {
            return true;
        }
        ids.extend(table.mount_aliases(copy.id));
    }
    crate::fd::names::any_on_mounts(&ids)
}

/// `propagate_mount_busy`'s reference count for the mount `id` at `target` of
/// the caller's namespace: a cwd or root on it, or a file opened through it.
fn mount_in_use(target: &str, id: u64) -> bool {
    let ns = current_mount_namespace();
    let table = match ns.as_ref() {
        Some(ns) => ns.store(),
        None => narf_filesystem::registry(),
    };
    let structs = fs_structs_by_table();
    let used = task_dir_mounts(table, structs.get(&mount_table_key(table)));
    is_task_dir_mount(table, &used, id)
        || crate::fd::names::any_on_mounts(&table.mount_aliases(id).into_iter().collect())
        || crate::fd::names::any_unpinned_under(target)
}

fn current_mount_list_with_names() -> alloc::vec::Vec<(alloc::string::String, alloc::string::String)>
{
    current_mount_namespace()
        .map(|ns| ns.list_with_names())
        .unwrap_or_else(|| narf_filesystem::registry().list_with_names())
}

fn current_mount_identity_at(path: &str) -> Option<(u64, bool)> {
    match checked_path::place_of(path) {
        Some(place) => Some(place.mount_identity()),
        None => table_mount_identity_at(path),
    }
}

/// [`current_mount_identity_at`] of the mount that the table has for `path`,
/// wherever a walk of it ended.
fn table_mount_identity_at(path: &str) -> Option<(u64, bool)> {
    match current_mount_namespace() {
        Some(ns) => ns.mount_identity_at(path),
        None => narf_filesystem::registry().mount_identity_at(path),
    }
}

pub(crate) fn current_mount_id_at(path: &str) -> Option<u64> {
    current_mount_identity_at(path).map(|(id, _)| id)
}

/// The id of the mount that the directory holding the last component of `path`
/// is on.
fn current_parent_mount_id_at(path: &str) -> Option<u64> {
    match checked_path::parent_place_of(path) {
        Some(place) => Some(place.walked_mount_id()),
        None => current_mount_id_at(parent_of_abs(path)),
    }
}

/// Whether `path` is the visible root of a mount in the calling task's
/// namespace. This is deliberately an exact-path lookup: a file *under* a
/// mount inherits its mount ID, but is not itself a mount root.
fn current_path_is_mount_root(path: &str) -> bool {
    let path = if path == "/" {
        path
    } else {
        path.trim_end_matches('/')
    };
    current_mount_namespace()
        .map(|ns| ns.list().iter().any(|mount| mount == path))
        .unwrap_or_else(|| {
            narf_filesystem::registry()
                .list()
                .iter()
                .any(|mount| mount == path)
        })
}

pub(crate) fn current_mount_arc(
    authority: &narf_capabilities::Cap<narf_filesystem::MountPoint, narf_capabilities::Grant>,
    path: &str,
    fs: alloc::sync::Arc<dyn narf_filesystem::FsInstance>,
) -> Result<
    narf_capabilities::Cap<narf_filesystem::MountPoint, narf_capabilities::Write>,
    narf_filesystem::FsError,
> {
    current_mount_arc_with_flags(authority, path, fs, narf_filesystem::mnt_flags::RELATIME)
}

/// [`current_mount_arc`] carrying the mount's `MNT_*` flags.
pub(crate) fn current_mount_arc_with_flags(
    authority: &narf_capabilities::Cap<narf_filesystem::MountPoint, narf_capabilities::Grant>,
    path: &str,
    fs: alloc::sync::Arc<dyn narf_filesystem::FsInstance>,
    flags: u64,
) -> Result<
    narf_capabilities::Cap<narf_filesystem::MountPoint, narf_capabilities::Write>,
    narf_filesystem::FsError,
> {
    current_mount_arc_with_source(authority, path, fs, flags, None)
}

/// [`current_mount_arc_with_flags`] recording the source string the mount
/// was made with (`mnt_devname`): `mount(2)`'s `source` (`"none"` for a NULL
/// one), or the new mount API's `fsconfig("source")`.
pub(crate) fn current_mount_arc_with_source(
    authority: &narf_capabilities::Cap<narf_filesystem::MountPoint, narf_capabilities::Grant>,
    path: &str,
    fs: alloc::sync::Arc<dyn narf_filesystem::FsInstance>,
    flags: u64,
    devname: Option<&str>,
) -> Result<
    narf_capabilities::Cap<narf_filesystem::MountPoint, narf_capabilities::Write>,
    narf_filesystem::FsError,
> {
    // `graft_tree`: a mount a task makes goes on top of whatever is mounted
    // at or below `path`, and covers it. Under a shared mount it is copied to
    // every mount that receives from that one (`propagate_mnt`).
    if let Some(ns) = current_mount_namespace() {
        ns.mount_arc_on_top(authority, path, fs, flags, devname)
    } else {
        narf_filesystem::registry().mount_arc_on_top(authority, path, fs, flags, devname)
    }
}

/// `fs/namespace.c::path_mount` — the `MS_*` bits a caller passes to
/// `mount(2)` translated into the `MNT_*` set stored on the mount:
///
/// ```text
/// if (flags & MS_RDONLY) mnt_flags |= MNT_READONLY;
/// if (flags & MS_NOSUID) mnt_flags |= MNT_NOSUID;
/// if (flags & MS_NODEV)  mnt_flags |= MNT_NODEV;
/// if (flags & MS_NOEXEC) mnt_flags |= MNT_NOEXEC;
/// ```
///
/// The two spaces are deliberately separate: `MS_*` is the syscall's
/// request, `MNT_*` is the property the attachment carries afterwards.
pub(crate) fn mnt_flags_from_ms(flags: u64) -> u64 {
    use narf_filesystem::mnt_flags;
    // /* Default to relatime unless overriden */
    // if (!(flags & MS_NOATIME)) mnt_flags |= MNT_RELATIME;
    let mut out = if flags & MS_NOATIME == 0 {
        mnt_flags::RELATIME
    } else {
        0
    };
    for (ms, mnt) in [
        (MS_NOSUID, mnt_flags::NOSUID),
        (MS_NODEV, mnt_flags::NODEV),
        (MS_NOEXEC, mnt_flags::NOEXEC),
        (MS_NOATIME, mnt_flags::NOATIME),
        (MS_NODIRATIME, mnt_flags::NODIRATIME),
    ] {
        if flags & ms != 0 {
            out |= mnt;
        }
    }
    // if (flags & MS_STRICTATIME) mnt_flags &= ~(MNT_RELATIME | MNT_NOATIME);
    if flags & MS_STRICTATIME != 0 {
        out &= !(mnt_flags::RELATIME | mnt_flags::NOATIME);
    }
    if flags & MS_RDONLY != 0 {
        out |= mnt_flags::READONLY;
    }
    if flags & MS_NOSYMFOLLOW != 0 {
        out |= mnt_flags::NOSYMFOLLOW;
    }
    out
}

/// The stored `MNT_*` set of the mount at exactly `path` (no superblock
/// contribution), or `None` when `path` is not a mount root.
pub(crate) fn current_mount_flags_exact(path: &str) -> Option<u64> {
    if let Some(ns) = current_mount_namespace() {
        ns.mount_flags_exact(path)
    } else {
        narf_filesystem::registry().mount_flags_exact(path)
    }
}

/// The `MNT_*` flags of the mount covering `path` in the caller's
/// namespace, or of the one that the walk of a [`CheckedPath`] ended on. A path
/// no mount covers has no restrictions.
pub(crate) fn current_mount_flags_at(path: &str) -> u64 {
    if let Some(place) = checked_path::place_of(path) {
        return place.mount_flags();
    }
    if let Some(ns) = current_mount_namespace() {
        ns.flags_at(path)
    } else {
        narf_filesystem::registry().flags_at(path)
    }
    .unwrap_or(0)
}

/// `fs/namespace.c::mnt_want_write` — the gate every syscall that changes
/// something on a mount passes through first:
///
/// ```text
/// if (mnt->mnt_sb->s_readonly_remount || __mnt_is_readonly(mnt))
///         return -EROFS;
/// ```
///
/// EROFS, not EACCES: "read-only file system" is a property of the mount,
/// not of the caller, and userspace branches on the difference — a build
/// system retries elsewhere on EROFS and gives up on EACCES.
///
/// Returns immediately when no mount anywhere carries a restriction, so an
/// ordinary system never pays for the mount-table walk.
pub(crate) fn mnt_want_write(path: &str) -> Result<(), i64> {
    if !narf_filesystem::any_restricted_mounts() {
        return Ok(());
    }
    if current_mount_flags_at(path) & narf_filesystem::mnt_flags::READONLY != 0 {
        return Err(-EROFS); // -EROFS
    }
    Ok(())
}

/// `mnt_want_write_file`: [`mnt_want_write`] for the mount that `file` was
/// opened on, whichever mount namespace that is in and whatever the path leads
/// to by now.
pub(crate) fn mnt_want_write_file(file: &crate::fd::OpenFileDescription) -> Result<(), i64> {
    if !narf_filesystem::any_restricted_mounts() {
        return Ok(());
    }
    let flags = file.name().map_or(0, |name| name.mount_flags());
    if flags & narf_filesystem::mnt_flags::READONLY != 0 {
        return Err(-EROFS);
    }
    Ok(())
}

/// The superblock flags of what `path` leads to, or 0 while no superblock has
/// ever carried a sync flag.
pub(crate) fn sync_flags_at(path: &str) -> u64 {
    if !narf_filesystem::sb_flags::any_sync() {
        return 0;
    }
    current_fs_arc_at(path).map_or(0, |fs| narf_filesystem::sb_flags::of(&fs))
}

/// `IS_DIRSYNC(dir)`: after a namespace change under `path` (create,
/// unlink, rename, link, mkdir, rmdir, symlink, mknod) on a filesystem
/// mounted `MS_DIRSYNC` — or `MS_SYNC`, whose synchronous-I/O promise
/// covers directory updates too — commit the parent directory before the
/// syscall returns, so the name change is on stable storage and not only
/// in the page cache. Linux leaves this to each filesystem's create/
/// unlink/rename (`if (IS_DIRSYNC(dir)) ... sync`); NARF's backends share
/// the `DirOps` seam, so the syscall layer does it once here through the
/// parent's `fsync`.
///
/// Call only after the mutation succeeded. A sync failure is the
/// syscall's error, as a failed `generic_write_sync` is the write's: the
/// name may already be changed, but reporting success would promise a
/// durability the device did not confirm.
///
/// `chattr +S` and `+D` ask for the same of one directory (`S_SYNC`,
/// `S_DIRSYNC`).
///
/// Returns immediately when no superblock has ever carried a sync flag,
/// so an ordinary system never pays the mount-table walk.
pub(crate) fn dirsync_parent(
    path: &str,
    parent: &dyn narf_filesystem::DirOps,
) -> Result<(), narf_filesystem::FsError> {
    use narf_filesystem::sb_flags;
    let sync = narf_filesystem::FS_SYNC_FL | narf_filesystem::FS_DIRSYNC_FL;
    if parent.dir_inode_flags() & sync == 0
        && sync_flags_at(path) & (sb_flags::DIRSYNC | sb_flags::SYNCHRONOUS) == 0
    {
        return Ok(());
    }
    match poll_blocking(parent.fsync(false)) {
        Some(result) => result,
        None => Err(narf_filesystem::FsError::Io(
            narf_block::BlockError::IOError,
        )),
    }
}

/// Change the `MNT_*` flags of the mount at exactly `path`, and of those below
/// it when `recursive`, in the caller's mount namespace. See
/// [`narf_filesystem::VfsRegistry::change_flags_at`].
pub(crate) fn current_change_mount_flags(
    path: &str,
    recursive: bool,
    change: &dyn Fn(u64) -> u64,
) -> Result<(), narf_filesystem::FsError> {
    if let Some(ns) = current_mount_namespace() {
        ns.change_flags_at(path, recursive, change)
    } else {
        narf_filesystem::registry().change_flags_at(path, recursive, change)
    }
}

/// `has_locked_children`: whether something is locked in place at or below
/// `path` on the mount `id` of the caller's mount namespace. See
/// [`narf_filesystem::VfsRegistry::has_locked_children`].
pub(crate) fn current_has_locked_children(id: u64, path: &str) -> bool {
    // Nothing is in the initial namespace.
    current_mount_namespace().is_some_and(|ns| ns.store().has_locked_children(id, path))
}

/// [`current_has_locked_children`] of the mount that `path` is on.
fn current_locks_below(path: &str) -> bool {
    current_mount_namespace().is_some()
        && current_mount_id_at(path).is_some_and(|id| current_has_locked_children(id, path))
}

/// `mount_too_revealing`: the flags for a new mount of `fs`, which the caller
/// asks to have `flags`. `None` where the caller's mount namespace is one of a
/// user namespace that `fs` would show more than a mount in it already does,
/// and Linux answers `EPERM`. Only proc and sysfs can (`SB_I_USERNS_VISIBLE`).
///
/// LINUX-GAP: `subset=pid` makes no smaller procfs, and does not exempt one.
pub(crate) fn unrevealing_mount_flags(
    fs: &dyn narf_filesystem::FsInstance,
    flags: u64,
) -> Option<u64> {
    let fs_type = fs.fs_type();
    let Some(ns) = current_mount_namespace() else {
        return Some(flags);
    };
    if ns.owner().is_none() || !matches!(fs_type, "proc" | "sysfs") {
        return Some(flags);
    }
    let locks = ns.store().already_visible(fs_type, flags)?;
    Some(flags | locks)
}

/// `do_change_type` in the caller's mount namespace (its private table when it
/// unshared CLONE_NEWNS, else the global registry). Returns false = no mount at
/// `path` (ENOENT).
pub(crate) fn current_change_propagation(
    path: &str,
    prop: narf_filesystem::MntPropagation,
    recursive: bool,
) -> bool {
    if let Some(ns) = current_mount_namespace() {
        ns.change_propagation_at(path, prop, recursive)
    } else {
        narf_filesystem::registry().change_propagation_at(path, prop, recursive)
    }
}

/// `(path, group_id)` of the mount covering `abs` in the caller's namespace.
fn current_covering_mount_info(abs: &str) -> Option<(alloc::string::String, u64)> {
    if let Some(ns) = current_mount_namespace() {
        ns.covering_mount_info(abs)
    } else {
        narf_filesystem::registry().covering_mount_info(abs)
    }
}

/// Immediate child mounts of directory `path` in the current task's
/// mount namespace (the global registry when it has none) — the mount
/// points a directory listing merges after the covering filesystem's
/// own entries. Mirrors [`current_covering_mount_info`].
fn current_child_mounts(
    path: &str,
) -> alloc::vec::Vec<(alloc::string::String, narf_filesystem::FileType)> {
    if let Some(ns) = current_mount_namespace() {
        ns.child_mounts(path)
    } else {
        narf_filesystem::registry().child_mounts(path)
    }
}

/// `do_loopback`: bind the tree at `source` at `target`, on top, with the
/// mounts below it when `recursive`. Each keeps the flags it has at `source`
/// (`clone_mnt`), whatever flags the bind was asked for with.
fn current_bind_mount(
    authority: &narf_capabilities::Cap<narf_filesystem::MountPoint, narf_capabilities::Grant>,
    source: &str,
    target: &str,
    recursive: bool,
) -> Result<(), narf_filesystem::FsError> {
    let purpose = narf_filesystem::propagation::CloneFor::Bind;
    let tree = current_clone_mount_tree(source, recursive, purpose)?;
    current_mount_tree_on_top(authority, target, tree)
}

/// Whether `path_pivot_root` refuses this pivot because one of the mounts it
/// would detach from or attach to is shared, or the new root is locked.
pub(crate) fn current_pivot_is_refused(old_root: &str, new_root: &str, put_old: &str) -> bool {
    if let Some(ns) = current_mount_namespace() {
        ns.pivot_is_refused(old_root, new_root, put_old)
    } else {
        narf_filesystem::registry().pivot_is_refused(old_root, new_root, put_old)
    }
}

/// `pivot_root`'s reattachment of the old root — with every mount below it
/// except the new root's subtree — at `put_old`, in the caller's mount
/// namespace. See [`narf_filesystem::VfsRegistry::attach_old_root`].
pub(crate) fn current_attach_old_root(
    old_root: &str,
    new_root: &str,
    put_old: &str,
) -> Result<u64, narf_filesystem::FsError> {
    if let Some(ns) = current_mount_namespace() {
        ns.attach_old_root(old_root, new_root, put_old)
    } else {
        narf_filesystem::registry().attach_old_root(old_root, new_root, put_old)
    }
}

/// Where `host` — a path in an old root `pivot_root` moved — is attached now
/// in the caller's mount namespace. See
/// [`narf_filesystem::VfsRegistry::pivoted_location`].
pub(crate) fn current_pivoted_location(host: &str) -> Option<alloc::string::String> {
    if let Some(ns) = current_mount_namespace() {
        ns.pivoted_location(host)
    } else {
        narf_filesystem::registry().pivoted_location(host)
    }
}

pub(crate) fn current_move_mount(
    authority: &narf_capabilities::Cap<narf_filesystem::MountPoint, narf_capabilities::Grant>,
    source: &str,
    target: &str,
) -> Result<(), narf_filesystem::FsError> {
    if let Some(ns) = current_mount_namespace() {
        let _ = authority;
        ns.move_mount(source, target)
    } else {
        narf_filesystem::registry().move_mount(authority, source, target)
    }
}

/// Look up the mount namespace of an arbitrary task by id.
pub fn mount_namespace_of(task: u64) -> Option<alloc::sync::Arc<narf_filesystem::MountNamespace>> {
    if TASK_MOUNT_NS_COUNT.load(core::sync::atomic::Ordering::Acquire) == 0
        || crate::umh::walks_as_kernel(task)
    {
        return None;
    }
    let g = TASK_MOUNT_NS.lock();
    g.as_ref().and_then(|m| m.get(&task).cloned())
}

/// Mint the real namespace fd named by `/proc/<pid>/ns/<flavour>` or the
/// equivalent pidfd ioctl. Mount and cgroup namespaces are bridged here
/// because their backing objects live outside `userspace::namespaces`. `None`
/// for a task that has exited: only its PID and user namespaces are left
/// (`exit_task_namespaces`).
#[cfg(feature = "container")]
pub fn namespace_fd_for_task(
    task: u64,
    flavour: crate::namespaces::NsFlavour,
) -> Option<alloc::sync::Arc<crate::namespaces::NsFd>> {
    use crate::namespaces::{HeldNs, NsFd, NsFlavour};
    // Exit marks the task before it gives up its namespaces, so the test
    // comes after the reference is taken.
    let subject = crate::task::task_get(task);
    let gone = || {
        !matches!(flavour, NsFlavour::Pid | NsFlavour::User)
            && subject.as_ref().is_some_and(|t| {
                t.state.load(core::sync::atomic::Ordering::Acquire) == crate::task::TASK_ZOMBIE
            })
    };
    let held = match flavour {
        NsFlavour::Mnt => {
            HeldNs::Mnt(mount_namespace_of(task).unwrap_or_else(narf_filesystem::initial_mount_ns))
        }
        NsFlavour::Cgroup => {
            #[cfg(feature = "cgroup")]
            {
                // Procfs namespace fds are also exercised before the normal
                // cross-crate init path in host tests.  Install the shared
                // allocator here as well so the initial cgroup namespace can
                // never be minted with the filesystem fallback identity 0.
                narf_filesystem::install_ns_id_alloc_hook(crate::namespaces::alloc_ns_id);
                narf_filesystem::install_ns_tree_hooks(
                    crate::namespaces::ns_tree_add,
                    crate::namespaces::ns_tree_remove,
                );
                let pid = task_to_pid_raw(task).unwrap_or(task);
                HeldNs::Cgroup(narf_filesystem::cgroupfs::cgroup_namespace_of(pid))
            }
            #[cfg(not(feature = "cgroup"))]
            {
                return None;
            }
        }
        other => return crate::namespaces::ns_fd_for(task, other).filter(|_| !gone()),
    };
    Some(NsFd::new(held)).filter(|_| !gone())
}

/// `kernel/nscommon.c::may_see_all_namespaces`.
///
/// ```text
/// return (task_active_pid_ns(current) == &init_pid_ns) &&
///        ns_capable_noaudit(init_pid_ns.user_ns, CAP_SYS_ADMIN);
/// ```
///
/// Both halves matter: CAP_SYS_ADMIN inside a pid namespace is authority
/// over that namespace, not over the system, so a container root must not be
/// able to enumerate its host's namespaces.
#[cfg(feature = "container")]
fn may_see_all_namespaces(task: u64) -> bool {
    let in_initial_pid_ns = crate::pid_ns::ns_of(task).is_none();
    in_initial_pid_ns && capable(CAP_SYS_ADMIN)
}

/// `current_in_namespace` for the two flavours whose per-task tables live in
/// this layer. See `namespaces::task_is_in_namespace`, which dispatches here.
#[cfg(feature = "container")]
pub fn task_is_in_fs_namespace(task: u64, held: &crate::namespaces::HeldNs) -> bool {
    use crate::namespaces::HeldNs;
    match held {
        HeldNs::Mnt(ns) => {
            // No per-task entry means the task is in the INITIAL mount
            // namespace, which is a real object with a reserved id.
            let mine = mount_namespace_of(task).map_or(narf_filesystem::NS_INIT_ID_MNT, |n| n.id());
            mine == ns.id()
        }
        #[cfg(feature = "cgroup")]
        HeldNs::Cgroup(ns) => {
            let pid = task_to_pid_raw(task).unwrap_or(task);
            narf_filesystem::cgroupfs::cgroup_namespace_of(pid).id() == ns.id()
        }
        _ => false,
    }
}

/// Rejoin the initial mount namespace: drop the per-task override, so
/// the task reads the global registry again.
#[cfg(feature = "container")]
pub fn install_initial_mount_namespace(task: u64) {
    remove_mount_namespace(task);
}

/// Wave-67 — install a private mount namespace for `task`. Replaces
/// any existing entry. Used by `setns` and the fork-inheritance
/// path.
pub fn install_mount_namespace(task: u64, ns: alloc::sync::Arc<narf_filesystem::MountNamespace>) {
    task_mount_ns_init();
    let mut g = TASK_MOUNT_NS.lock();
    if let Some(m) = g.as_mut() {
        if m.insert(task, alloc::sync::Arc::clone(&ns)).is_none() {
            TASK_MOUNT_NS_COUNT.fetch_add(1, core::sync::atomic::Ordering::Release);
        }
    }
    drop(g);
    // Only now is the task found to be in it.
    ns.store().set_entered();
}

fn remove_mount_namespace(task: u64) {
    if TASK_MOUNT_NS_COUNT.load(core::sync::atomic::Ordering::Acquire) == 0 {
        return;
    }
    if TASK_MOUNT_NS
        .lock()
        .as_mut()
        .and_then(|namespaces| namespaces.remove(&task))
        .is_some()
    {
        TASK_MOUNT_NS_COUNT.fetch_sub(1, core::sync::atomic::Ordering::Release);
    }
}

/// Wave-67 — child inherits the parent's mount namespace by Arc
/// share (no deep clone — they keep the same view until one calls
/// unshare(CLONE_NEWNS) again). A parent in the root-global view
/// leaves the child in the same root-global view.
pub(crate) fn mount_ns_inherit(parent_task: u64, child_task: u64) {
    if TASK_MOUNT_NS_COUNT.load(core::sync::atomic::Ordering::Acquire) == 0 {
        return;
    }
    let parent_ns = {
        let g = TASK_MOUNT_NS.lock();
        g.as_ref().and_then(|m| m.get(&parent_task).cloned())
    };
    if let Some(ns) = parent_ns {
        install_mount_namespace(child_task, ns);
    }
}

// ── procfs /proc/<pid>/ns/* + uid_map/gid_map + mountinfo hooks ──
//
// Installed via `narf_filesystem::procfs::install_ns_proc_hooks` at
// boot so procfs can render namespace state without depending on the
// namespaces module. All take an OUTER pid (what /proc/<pid> names)
// and resolve it to a TaskId.

/// `/proc/<pid>/ns/<flavour>` readlink text, e.g. "uts:[42]".
#[cfg(feature = "container")]
pub fn proc_ns_readlink(pid: u64, tag: u8) -> Option<alloc::string::String> {
    use narf_filesystem::procfs::ns_tag;
    let task = pid_to_task_raw(pid)
        .or_else(|| linux_tid_to_task_raw(pid))
        .unwrap_or(pid);
    let flavour = match tag {
        ns_tag::UTS => crate::namespaces::NsFlavour::Uts,
        ns_tag::NET => crate::namespaces::NsFlavour::Net,
        ns_tag::IPC => crate::namespaces::NsFlavour::Ipc,
        ns_tag::PID => crate::namespaces::NsFlavour::Pid,
        ns_tag::MNT => crate::namespaces::NsFlavour::Mnt,
        ns_tag::USER => crate::namespaces::NsFlavour::User,
        ns_tag::CGROUP => crate::namespaces::NsFlavour::Cgroup,
        ns_tag::TIME => crate::namespaces::NsFlavour::Time,
        ns_tag::TIME_FOR_CHILDREN => crate::namespaces::NsFlavour::TimeForChildren,
        _ => return None,
    };
    namespace_fd_for_task(task, flavour).map(|fd| fd.link_text())
}

/// `/proc/<pid>/mountinfo` in the task's visible mount and chroot view.
///
/// The global registry stores backing paths, while a task with a chroot must
/// observe those paths relative to its root. Returning `None` for a global
/// task used to make procfs render the backing paths directly (for example
/// `/mnt/sys/kernel/debug` to PID 1 rooted at `/mnt`), so systemd could not
/// find the mount it had just created when it rescanned mountinfo.
/// Answer `narf_filesystem::caller_capable` for the task currently running.
///
/// Installed as the filesystem layer's caller-capability hook. A driver that
/// needs Linux's `capable(CAP_X)` — one asked deep inside a driver rather
/// than at the syscall boundary — gets exactly that and nothing else: no
/// credential it could keep, no way to ask about a different task.
///
/// `task_capable` is host-scoped, which is what `capable()` means:
/// `ns_capable(&init_user_ns, cap)`. A container root holding the capability
/// only in its own user namespace answers false, so a namespaced process
/// cannot use a driver to reach past its namespace.
pub fn caller_capable(cap: u32) -> bool {
    task_capable(current_task_id(), cap)
}

/// Answer [`narf_filesystem::caller_file`] for the task currently running.
pub fn caller_file(fd: i32) -> Result<Arc<dyn narf_filesystem::FileOps>, narf_filesystem::FsError> {
    handler_sys_ioctl::fget(fd).map(|opened| opened.file)
}

/// Answer `narf_filesystem::caller_in_group_or_capable` for the task
/// currently running — `fs/inode.c::in_group_or_capable` for one inode.
///
/// Installed as the filesystem layer's hook so `posix_acl_update_mode`
/// can decide whether setting an access ACL keeps the file's S_ISGID.
/// Like the capability hook, it hands out an ANSWER about one inode, not
/// a credential the filesystem could reuse.
pub fn caller_in_group_or_capable(uid: u32, gid: u32) -> bool {
    task_in_group_or_capable(current_task_id(), uid, gid)
}

/// Whether `task` has none of its root, its working directory and its mount
/// namespace any more: Linux's task without `fs` and `nsproxy`. Exit marks the
/// task before it gives them up, and then nothing in their tables is what a
/// task in the initial ones has too, so ask this after reading them. The
/// current task has them.
fn has_left_fs(task: u64) -> bool {
    task != current_task_id() && crate::task::task_has_exited(task)
}

/// `None` for a task that has exited.
pub fn proc_ns_mountinfo(pid: u64) -> Option<alloc::string::String> {
    let task = proc_pid_to_tid(pid);
    let mut s = alloc::string::String::new();
    use core::fmt::Write as _;
    for (id, parent, visible, name, mnt_opts, sb_opts, super_flags, source, root, propagation) in
        mountinfo_rows_seen_by(task)
    {
        // Then the option halves: this attachment's MNT_* flags, the
        // filesystem's `show_options` text, and the superblock's `rw`/`ro` +
        // `show_sb_opts` (procfs renders the first before mountinfo's `-`
        // and the other two after it); then the source (`show_devname`, else
        // `mnt_devname`), the mount root's path inside its filesystem and the
        // propagation fields that go before the `-`.
        let _ = writeln!(
            s,
            "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
            id, parent, visible, name, mnt_opts, sb_opts, super_flags, source, root, propagation
        );
    }
    (!has_left_fs(task)).then_some(s)
}

/// The mount rows `task` sees: its namespace's mounts reachable from its root,
/// each once, with mount points relative to that root —
/// `fs/proc_namespace.c::show_mountinfo` printing `seq_path_root` and
/// skipping a mount the root does not reach, and `do_listmount` /
/// `do_statmount` asking the same of the caller's root. A `pivot_root`'s
/// moved mounts are listed once, where this root reaches them
/// (`VfsRegistry::list_mountinfo_from`).
pub(crate) fn mountinfo_rows_seen_by(task: u64) -> alloc::vec::Vec<narf_filesystem::MountInfoRow> {
    let process_root = root_dir_of(task).unwrap_or_else(|| alloc::string::String::from("/"));
    let rows = mount_namespace_of(task)
        .map(|ns| ns.list_mountinfo_from(&process_root))
        .unwrap_or_else(|| narf_filesystem::registry().list_mountinfo_from(&process_root));
    rows.into_iter()
        .filter_map(|mut row| {
            if process_root != "/" {
                row.2 = if row.2 == process_root {
                    alloc::string::String::from("/")
                } else {
                    let rel = row.2.strip_prefix(process_root.as_str())?;
                    if !rel.starts_with('/') {
                        return None;
                    }
                    alloc::string::String::from(rel)
                };
            }
            Some(row)
        })
        .collect()
}

/// Current mount-table generation in the named task's mount namespace. Procfs
/// uses this to expose Linux's `POLLPRI` edge on an open mountinfo file after
/// attach, detach, or move operations. `None` for a task that has exited.
pub fn proc_ns_mountinfo_generation(pid: u64) -> Option<u64> {
    let task = proc_pid_to_tid(pid);
    let generation = with_mount_table(task, |table| table.mountinfo_generation());
    (!has_left_fs(task)).then_some(generation)
}

/// `file->f_cred`, as far as [`Self::capable`] needs it.
#[cfg(feature = "container")]
#[derive(Clone, Debug)]
pub(crate) struct OpenerCred {
    user_ns: Arc<crate::namespaces::UserNamespace>,
    euid: u32,
    effective: u64,
}

#[cfg(feature = "container")]
impl OpenerCred {
    /// Of the current task, which opens a file.
    pub(crate) fn current() -> Self {
        let opener = current_task_id();
        Self {
            user_ns: crate::namespaces::current_user_ns(opener),
            euid: read_uidgid(opener).euid,
            effective: read_caps(opener).effective,
        }
    }

    /// `file_ns_capable`: whoever opened the file has `cap` over `target`.
    pub(crate) fn capable(&self, target: &crate::namespaces::UserNamespace, cap: u32) -> bool {
        cred_ns_capable(&self.user_ns, self.euid, self.effective, target, cap)
    }
}

/// Per-open procfs state, mirroring proc_id_map_open and file->f_cred.
#[cfg(feature = "container")]
struct ProcNsIdMap {
    target: Arc<crate::namespaces::UserNamespace>,
    opener_ns: Arc<crate::namespaces::UserNamespace>,
    opener_ids: UidGid,
    opener_caps: u64,
    owners: (u32, u32),
    file: narf_filesystem::procfs::NsIdMapFile,
    /// The path's procfs inode, so `fstat` of the open file matches `stat`.
    ino: u64,
}

#[cfg(feature = "container")]
impl ProcNsIdMap {
    fn opener_capable(&self, target: &crate::namespaces::UserNamespace, cap: u32) -> bool {
        cred_ns_capable(
            &self.opener_ns,
            self.opener_ids.euid,
            self.opener_caps,
            target,
            cap,
        )
    }
}

/// Open callback: pin the namespace even if the task later unshares or exits.
#[cfg(feature = "container")]
pub fn proc_ns_idmap_open(
    pid: u64,
    file: narf_filesystem::procfs::NsIdMapFile,
    write: bool,
    ino: u64,
) -> Result<Arc<dyn narf_filesystem::FileOps>, narf_filesystem::FsError> {
    let task = pid_to_task_raw(pid)
        .or_else(|| linux_tid_to_task_raw(pid))
        .ok_or(narf_filesystem::FsError::NotFound)?;
    let opener = current_task_id();
    let target = crate::namespaces::current_user_ns(task);
    if write
        && file == narf_filesystem::procfs::NsIdMapFile::Setgroups
        && !task_ns_capable(opener, &target, CAP_SYS_ADMIN)
    {
        return Err(narf_filesystem::FsError::PermissionDenied);
    }
    let ids = read_uidgid(task);
    Ok(Arc::new(ProcNsIdMap {
        target,
        opener_ns: crate::namespaces::current_user_ns(opener),
        opener_ids: read_uidgid(opener),
        opener_caps: read_caps(opener).effective,
        owners: (ids.euid, ids.egid),
        file,
        ino,
    }))
}

#[cfg(feature = "container")]
impl narf_filesystem::FileOps for ProcNsIdMap {
    fn ino(&self) -> u64 {
        self.ino
    }
    fn inode_attrs(&self) -> narf_filesystem::InodeAttrs {
        narf_filesystem::InodeAttrs {
            dev: narf_filesystem::procfs::proc_dev(),
            ..Default::default()
        }
    }
    fn read<'a>(&'a self, offset: u64, buf: &'a mut [u8]) -> narf_filesystem::FsFuture<'a, usize> {
        alloc::boxed::Box::pin(async move {
            use narf_filesystem::procfs::NsIdMapFile;
            let text = match self.file {
                NsIdMapFile::UidMap => self.target.render_map(true, &self.opener_ns),
                NsIdMapFile::GidMap => self.target.render_map(false, &self.opener_ns),
                NsIdMapFile::ProjidMap => self.target.render_projid_map(&self.opener_ns),
                NsIdMapFile::Setgroups => {
                    alloc::string::String::from(self.target.render_setgroups())
                }
            };
            let start = usize::try_from(offset)
                .unwrap_or(usize::MAX)
                .min(text.len());
            let count = buf.len().min(text.len() - start);
            buf[..count].copy_from_slice(&text.as_bytes()[start..start + count]);
            Ok(count)
        })
    }
    fn write<'a>(&'a self, offset: u64, buf: &'a [u8]) -> narf_filesystem::FsFuture<'a, usize> {
        alloc::boxed::Box::pin(async move {
            if offset != 0 {
                return Err(narf_filesystem::FsError::InvalidData);
            }
            proc_ns_idmap_write(self, buf)
        })
    }
    fn stat(&self) -> narf_filesystem::Stat {
        narf_filesystem::Stat {
            size: 0,
            blocks: 0,
            mtime_cycles: 0,
            mode: narf_filesystem::Mode {
                file_type: narf_filesystem::FileType::File,
                perms: 0o644,
            },
        }
    }
    fn owners(&self) -> (u32, u32) {
        self.owners
    }
}

/// `/proc/<pid>/{uid,gid,projid}_map` and `setgroups` writes.
#[cfg(feature = "container")]
fn proc_ns_idmap_write(
    opened: &ProcNsIdMap,
    bytes: &[u8],
) -> Result<usize, narf_filesystem::FsError> {
    let writer = current_task_id();
    let file = opened.file;
    let target_ns = &opened.target;
    if file == narf_filesystem::procfs::NsIdMapFile::Setgroups {
        if bytes.len() >= 8 {
            return Err(narf_filesystem::FsError::InvalidData);
        }
        let text =
            core::str::from_utf8(bytes).map_err(|_| narf_filesystem::FsError::InvalidData)?;
        let text = text.trim_end_matches(char::is_whitespace);
        let allow = match text {
            "allow" => true,
            "deny" => false,
            _ => return Err(narf_filesystem::FsError::InvalidData),
        };
        // `proc_setgroups_write` judges the request only against the
        // namespace's state (`write_setgroups`): "allow" after a deny, or
        // "deny" after a gid_map, is -EPERM — which is what the initial
        // namespace's identity gid_map makes of "deny". It does not ask
        // whether the namespace has a parent. The authority to write is the
        // opener's CAP_SYS_ADMIN over the namespace, which
        // `proc_setgroups_open` tested and the open captured.
        if !opened.opener_capable(target_ns, CAP_SYS_ADMIN) {
            return Err(narf_filesystem::FsError::OperationNotPermitted);
        }
        return target_ns
            .write_setgroups(allow)
            .map(|_| bytes.len())
            .map_err(|_| narf_filesystem::FsError::OperationNotPermitted);
    }
    let text = core::str::from_utf8(bytes).map_err(|_| narf_filesystem::FsError::InvalidData)?;
    if bytes.len() >= 4096 {
        return Err(narf_filesystem::FsError::InvalidData);
    }
    let mut entries = alloc::vec::Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let mut it = line.split_whitespace();
        let inner: u32 = it
            .next()
            .and_then(|v| v.parse().ok())
            .ok_or(narf_filesystem::FsError::InvalidData)?;
        let outer: u32 = it
            .next()
            .and_then(|v| v.parse().ok())
            .ok_or(narf_filesystem::FsError::InvalidData)?;
        let count: u32 = it
            .next()
            .and_then(|v| v.parse().ok())
            .ok_or(narf_filesystem::FsError::InvalidData)?;
        if it.next().is_some() || count == 0 {
            return Err(narf_filesystem::FsError::InvalidData);
        }
        entries.push(crate::namespaces::IdMapEntry {
            inner_start: inner,
            outer_start: outer,
            count,
        });
    }
    let writer_ns = &opened.opener_ns;
    let failed = |error| match error {
        crate::namespaces::IdMapWriteError::Invalid => narf_filesystem::FsError::InvalidData,
        crate::namespaces::IdMapWriteError::Permission => {
            narf_filesystem::FsError::OperationNotPermitted
        }
    };
    if file == narf_filesystem::procfs::NsIdMapFile::ProjidMap {
        return target_ns
            .write_projid_map(entries, writer_ns)
            .map(|()| bytes.len())
            .map_err(failed);
    }
    let parent = target_ns
        .parent()
        .ok_or(narf_filesystem::FsError::OperationNotPermitted)?;
    let map_admin = opened.opener_capable(target_ns, CAP_SYS_ADMIN);
    let writer_uid_host = opened.opener_ids.euid;
    let writer_gid_host = opened.opener_ids.egid;
    let r = if file == narf_filesystem::procfs::NsIdMapFile::UidMap {
        target_ns.write_uid_map_authorized(
            entries,
            writer_ns,
            writer_uid_host,
            map_admin,
            task_ns_capable(writer, parent, CAP_SETUID)
                && opened.opener_capable(parent, CAP_SETUID),
            opened.opener_capable(parent, CAP_SETFCAP),
        )
    } else {
        target_ns.write_gid_map_authorized(
            entries,
            writer_ns,
            (writer_uid_host, writer_gid_host),
            map_admin,
            task_ns_capable(writer, parent, CAP_SETGID)
                && opened.opener_capable(parent, CAP_SETGID),
        )
    };
    r.map(|_| bytes.len()).map_err(failed)
}

/// Host-absolute inode ownership for `/proc/<pid>/{uid_map,gid_map,setgroups}`.
/// Linux's `task_dump_owner()` uses the task's kernel credential ids; the
/// namespace-visible ids in `TaskInfo` cannot be used for VFS permission
/// checks on a procfs mount owned by the parent namespace.
#[cfg(feature = "container")]
pub fn proc_ns_idmap_owners(pid: u64) -> Option<(u32, u32)> {
    let task = proc_pid_to_tid(pid);
    let ids = read_uidgid(task);
    Some((ids.euid, ids.egid))
}

// ── Wave-67: setns(target, nstype) ─────────────────────────────────
//
// Linux setns takes a namespace fd opened from /proc/[pid]/ns/<type> (or
// returned by a pidfd namespace ioctl). NARF supports that primary path and
// retains the older TaskId/ProcessId form only for compatibility tests.

// ── Wave-71: Per-task chroot table ────────────────────────────────
//
// Tracks each task's chroot-overridden notion of `/`. Absent entries
// mean the task sees the global root; present entries cause every
// absolute path the task hands to a path-resolving syscall to be
// rewritten under the stored prefix before resolution.
//
// pivot_root atomically replaces the entry; chroot installs it
// directly. fork inherits parent's entry; exec preserves it.
// Stored under linux-compat because chroot(2) is the entry point;
// pivot_root reuses the same slot.

static ROOT_DIR_TABLE: TaskMapTable<alloc::string::String> =
    [const { TaskMapShard::new() }; TASK_MAP_SHARDS];
static ROOT_DIR_COUNT: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

#[inline]
fn root_dir_prefix(task: u64) -> Option<alloc::string::String> {
    // Most tasks see the initial root. Like Linux's direct fs_struct pointer,
    // avoid consulting the compatibility side table while it is globally
    // empty; open_impl otherwise reads it for normalization and special-path
    // comparisons on every open.
    if ROOT_DIR_COUNT.load(core::sync::atomic::Ordering::Acquire) == 0 {
        return None;
    }
    task_map_get(&ROOT_DIR_TABLE, fs_key(task))
}

/// Root of the fs_struct keyed `key` (see [`fs_key`]).
fn root_dir_key_prefix(key: u64) -> Option<alloc::string::String> {
    if ROOT_DIR_COUNT.load(core::sync::atomic::Ordering::Acquire) == 0 {
        return None;
    }
    task_map_get(&ROOT_DIR_TABLE, key)
}

/// Set `task`'s root, with a reference on the mount covering it
/// (`set_fs_root`). Every task sharing its fs_struct sees the change.
///
/// `pin` is the resolved root dentry (`resolve_dir_dentry_absolute`),
/// dual-written alongside the string root (Refs #3177); `None` leaves
/// the root pin as it is.
fn set_root_dir(
    task: u64,
    root: alloc::string::String,
    pin: Option<(alloc::sync::Arc<narf_filesystem::Dentry>, u64)>,
) {
    let active = mount_active_at(task, &normalize_abs(&root));
    set_fs_root(task, root, active, pin);
}

/// Where a cwd at host path `cwd_host` is seen from the new root after
/// `pivot_root(new_root, put_old)` swapped out `old_root`, for a task whose
/// root was `old_root`. Linux moves only a pwd at the old root
/// (`chroot_fs_refs`), to the new root; every other pwd stays the directory
/// it was, which the new root sees inside its own tree or, in the old
/// tree, under put_old. Anywhere else (a cwd outside the old root) is "/".
pub(crate) fn pivot_cwd(
    cwd_host: &str,
    old_root: &str,
    new_root: &str,
    put_old: &str,
) -> alloc::string::String {
    let cwd = normalize_abs(cwd_host);
    let old_root = normalize_abs(old_root);
    let new_root = normalize_abs(new_root);
    let under = |path: &str, dir: &str| -> Option<alloc::string::String> {
        if path == dir {
            Some(alloc::string::String::new())
        } else if dir == "/" {
            Some(alloc::string::String::from(path))
        } else {
            path.strip_prefix(dir)
                .filter(|rest| rest.starts_with('/'))
                .map(alloc::string::String::from)
        }
    };
    if cwd == old_root {
        return alloc::string::String::from("/");
    }
    if let Some(rest) = under(&cwd, &new_root) {
        return if rest.is_empty() {
            alloc::string::String::from("/")
        } else {
            rest
        };
    }
    match (
        under(&cwd, &old_root),
        under(&normalize_abs(put_old), &new_root),
    ) {
        (Some(rest), Some(at)) if !at.is_empty() => alloc::format!("{at}{rest}"),
        _ => alloc::string::String::from("/"),
    }
}

/// `chroot_fs_refs`, for every fs_struct but the caller's (which
/// `pivot_root` moves itself): each one in `task`'s mount namespace whose
/// root is `old_root` gets `new_root` on the mount `active`, and each whose
/// cwd is at `old_root` moves to the new root on that mount too. Linux
/// compares `struct path`s across every process; NARF compares host paths
/// within one namespace, whose mount table makes the same path the same
/// mount. A cwd is kept as a path in its root's frame, so a moved root
/// re-expresses the cwd under it ([`pivot_cwd`]); a cwd moved under a root
/// that did not move is left where it is when the new root falls outside
/// that root.
///
/// The pins move with the strings: a moved root or cwd takes the new root's
/// (`new_root_pin`, resolved by the caller before the attach rearranged the
/// spellings); a cwd elsewhere keeps its own, as the directory does not
/// change, only its spelling. Refs #3177.
pub(crate) fn chroot_fs_refs(
    task: u64,
    old_root: &str,
    new_root: &str,
    put_old: &str,
    active: Option<alloc::sync::Arc<narf_filesystem::SuperActive>>,
    new_root_pin: Option<(alloc::sync::Arc<narf_filesystem::Dentry>, u64)>,
) {
    let ns = mount_namespace_of(task);
    let caller = fs_key(task);
    let old_root = normalize_abs(old_root);
    let new_root = normalize_abs(new_root);
    // The initial pwd pin for an fs_struct that has no pin entry yet —
    // one that never chdir'd or chrooted, so its cwd is the initial
    // mount's root. Resolved once: every task moved here shares the
    // caller's mount namespace.
    let initial_pwd = initial_fs_path(task);
    let new_root_pin = new_root_pin.map(|(dentry, mount_id)| FsPath {
        dentry,
        mount_id,
        active: active.clone(),
    });
    let mut keys = alloc::collections::BTreeSet::new();
    for other in crate::task::task_ids() {
        let same_ns = match (mount_namespace_of(other), ns.as_ref()) {
            (None, None) => true,
            (Some(theirs), Some(ours)) => alloc::sync::Arc::ptr_eq(&theirs, ours),
            _ => false,
        };
        let key = fs_key(other);
        if same_ns && key != caller {
            keys.insert(key);
        }
    }
    for key in keys {
        let root = root_dir_key_prefix(key).unwrap_or_else(|| alloc::string::String::from("/"));
        let cwd = task_map_get(&CWD_TABLE, key);
        let cwd_host = match (root.as_str(), cwd.as_deref()) {
            (_, None) => root.clone(),
            ("/", Some(cwd)) => alloc::string::String::from(cwd),
            (root, Some("/")) => alloc::string::String::from(root),
            (root, Some(cwd)) => alloc::format!("{root}{cwd}"),
        };
        let cwd_moves = normalize_abs(&cwd_host) == old_root;
        if root == old_root {
            set_root_dir_key(key, new_root.clone());
            set_fs_mount_key(key, true, active.clone());
            if let Some(pin) = &new_root_pin {
                set_root_pin_key(key, pin.clone(), initial_pwd.clone());
            }
            task_map_set(
                &CWD_TABLE,
                key,
                pivot_cwd(&cwd_host, &old_root, &new_root, put_old),
            );
            if cwd_moves {
                set_fs_mount_key(key, false, active.clone());
                match &new_root_pin {
                    Some(pin) => set_pwd_pin_key(key, pin.clone()),
                    None => ensure_fs_paths_key(key, initial_pwd.clone()),
                }
            }
            continue;
        }
        if !cwd_moves {
            continue;
        }
        let in_frame = if new_root == root {
            Some(alloc::string::String::from("/"))
        } else if root == "/" {
            Some(new_root.clone())
        } else {
            new_root
                .strip_prefix(root.as_str())
                .filter(|rest| rest.starts_with('/'))
                .map(alloc::string::String::from)
        };
        if let Some(cwd) = in_frame {
            task_map_set(&CWD_TABLE, key, cwd);
            set_fs_mount_key(key, false, active.clone());
            match &new_root_pin {
                Some(pin) => set_pwd_pin_key(key, pin.clone()),
                None => ensure_fs_paths_key(key, initial_pwd.clone()),
            }
        }
    }
}

/// Set `task`'s root to `root` on the mount `active` (`set_fs_root`).
/// `pin` is the resolved root dentry (`resolve_dir_dentry_absolute`),
/// dual-written alongside the string root (Refs #3177); `None` leaves
/// the root pin as it is.
pub(crate) fn set_fs_root(
    task: u64,
    root: alloc::string::String,
    active: Option<alloc::sync::Arc<narf_filesystem::SuperActive>>,
    pin: Option<(alloc::sync::Arc<narf_filesystem::Dentry>, u64)>,
) {
    let key = fs_key(task);
    set_root_dir_key(key, root);
    set_fs_mount_key(key, true, active.clone());
    if let Some((dentry, mount_id)) = pin {
        let pin = FsPath {
            dentry,
            mount_id,
            active,
        };
        // A new entry starts with the initial pwd pin; an existing
        // entry keeps the one it has.
        let initial_pwd = if task_map_get(&FS_PATH_TABLE, key).is_none() {
            initial_fs_path(task)
        } else {
            None
        };
        set_root_pin_key(key, pin, initial_pwd);
    }
}

fn set_root_dir_key(key: u64, root: alloc::string::String) {
    // A root is a directory's host path: no trailing `/` (but `/` itself),
    // no empty or dot components — the form every join and prefix test
    // below assumes. `chroot("/")` inside a root names that root.
    let root = normalize_abs(&root);
    let mut shard = ROOT_DIR_TABLE[task_map_shard(key)].map.lock();
    let roots = shard.get_or_insert_with(BTreeMap::new);
    if !roots.contains_key(&key) {
        // Publish the non-empty hint before the row. A racing reader that sees
        // it blocks on this shard lock until the insertion completes.
        ROOT_DIR_COUNT.fetch_add(1, core::sync::atomic::Ordering::Release);
    }
    roots.insert(key, root);
}

fn remove_root_dir_key(key: u64) {
    if ROOT_DIR_COUNT.load(core::sync::atomic::Ordering::Acquire) == 0 {
        return;
    }
    let removed = ROOT_DIR_TABLE[task_map_shard(key)]
        .map
        .lock()
        .as_mut()
        .and_then(|roots| roots.remove(&key));
    if removed.is_some() {
        ROOT_DIR_COUNT.fetch_sub(1, core::sync::atomic::Ordering::Release);
    }
}

/// Diagnostic: read the chroot prefix for `task`, or `None` if the
/// task sees the global root. Used by tests + procfs.
pub fn root_dir_of(task: u64) -> Option<alloc::string::String> {
    root_dir_prefix(task)
}

/// Install the filesystem root for a task before its first instruction.
///
/// Kernel boot uses this to make a directly loaded dynamic PID 1 observe the
/// mounted distro root from its first interpreter and pathname lookup.  It is
/// the same per-task root state `chroot(2)` installs, but does not require a
/// temporary userspace launcher to perform that syscall.
pub fn install_root_dir(task: u64, root: &str) -> bool {
    if !root.starts_with('/') {
        return false;
    }
    let root = root.trim_end_matches('/');
    let root = if root.is_empty() { "/" } else { root };
    // Dual-write (Refs #3177): pin the installed root dentry alongside
    // the string root. A root that does not resolve yet (a test fixture
    // path, a not-yet-mounted tree) installs the string only and leaves
    // the root pin at the initial root.
    let pin = resolve_dir_dentry_absolute(root);
    set_root_dir(task, alloc::string::String::from(root), pin);
    true
}

/// Test hook — drop every per-task entry.
#[doc(hidden)]
pub fn __test_root_dir_reset() {
    // A pivot in the initial mount namespace moved the root of that as well.
    narf_filesystem::registry().__test_reset_namespace_root();
    task_map_init(&ROOT_DIR_TABLE);
    ROOT_DIR_COUNT.store(0, core::sync::atomic::Ordering::Release);
    // The roots' mount references go too, after the shard locks.
    let mut released = alloc::vec::Vec::new();
    for shard in &FS_MOUNTS_TABLE {
        if let Some(entries) = shard.map.lock().as_mut() {
            released.extend(entries.values_mut().filter_map(|mounts| mounts.root.take()));
        }
    }
    drop(released);
    // The root pins go the same way (the pwd pins stay: a root reset is
    // not a cwd reset).
    let mut released_pins = alloc::vec::Vec::new();
    for shard in &FS_PATH_TABLE {
        if let Some(entries) = shard.map.lock().as_mut() {
            released_pins.extend(entries.values_mut().filter_map(|paths| paths.root.take()));
        }
    }
    drop(released_pins);
}

/// Rewrite `path` under the calling task's chroot, if any. Absolute
/// paths get the chroot prefix prepended; relative paths pass
/// through unchanged. Joining strips a leading `/` from `path` so
/// the result has no double-slash.
pub(crate) fn apply_chroot(path: &str) -> alloc::string::String {
    if let Some(host) = path.strip_prefix(HOST_ANCHORED) {
        return alloc::string::String::from(host);
    }
    let task = current_task_id();
    let prefix = match root_dir_prefix(task) {
        Some(p) => p,
        None => return alloc::string::String::from(path),
    };
    if !path.starts_with('/') {
        return alloc::string::String::from(path);
    }
    // The task's `/` is its root directory itself. Joining gave `<root>/`,
    // and `chroot("/")` — pacman's `_alpm_run_chroot` inside PID 1's root,
    // then `ldconfig -r .`'s `chroot(".")` — stored that as the new root, so
    // every later path became `<root>//etc/...`: `chmod` took the empty
    // component literally and failed ENOENT on a file `open` had just made.
    if path == "/" && prefix != "/" {
        return prefix;
    }
    // Compose prefix + path; prefix has no trailing `/` (except when
    // it equals `/`), path starts with `/`.
    let mut out = alloc::string::String::with_capacity(prefix.len() + path.len());
    if prefix != "/" {
        out.push_str(&prefix);
    }
    out.push_str(path);
    out
}

// ── Wave-71: chroot(2) ────────────────────────────────────────────

// ── Wave-71: pivot_root(2) ────────────────────────────────────────
//
// Linux semantics: the calling task's old root becomes accessible at
// `put_old` (an absolute path under `new_root`), and `new_root`
// becomes the new `/`. NARF approximation: register `put_old`
// (resolved under the new root) as a bind mount of the previous
// root path, then install the new chroot.

// ── Wave-71 test hooks ────────────────────────────────────────────
//
// Smokes in `mount_e2e_tests` drive the syscall handlers through a
// synthetic TrapContext + kernel-heap path buffers. These thin
// wrappers expose the file-private handlers without re-exporting
// the entire `sys_*` family.

#[doc(hidden)]
pub fn apply_chroot_for_test(p: &str) -> alloc::string::String {
    apply_chroot(p)
}

/// Test hook for [`d_path_from_root`] — the `d_path()` rendering rule behind
/// `/proc/[pid]/root`.
#[doc(hidden)]
pub fn d_path_from_root_for_test(target: &str, reader_root: &str) -> alloc::string::String {
    d_path_from_root(target, reader_root)
}

// ── ClockGetTime — write timespec to user buffer ──────────────────
//
// arg0 = clock id (POSIX-shaped):
//   0 = CLOCK_REALTIME   — wall time via `time::now_wall()`,
//                          driven by `set_wall_offset` / leap-smear.
//   1 = CLOCK_MONOTONIC  — `narf_time::monotonic_ns()`.
//   Anything else → InvalidOp (no boot-time / process-cpu clocks yet).
//
// arg1 is the user vaddr of a `timespec { i64 tv_sec; i64 tv_nsec; }`.
// Handlers run in the calling task's CR3 / TTBR so the user pointer
// resolves directly.
//
// The wall offset starts at 0 (the kernel's "epoch" coincides with
// boot-time monotonic 0), and a future userspace `settimeofday`
// surface will drive `set_wall_offset` to push it onto Unix time.
// Until then a CLOCK_REALTIME read just looks like a monotonic
// counter — which still satisfies the documented C99 "monotonic
// non-decreasing" contract that `clock_gettime` consumers check.

const CLOCK_REALTIME: u64 = 0;
const CLOCK_MONOTONIC: u64 = 1;
const CLOCK_PROCESS_CPUTIME_ID: u64 = 2;
const CLOCK_THREAD_CPUTIME_ID: u64 = 3;
// CLOCK_MONOTONIC_RAW is the counter at its own rate; CLOCK_MONOTONIC and
// CLOCK_BOOTTIME are the NTP-steered clock (`narf_time::steer`), BOOTTIME
// plus the time spent suspended.
const CLOCK_MONOTONIC_RAW: u64 = 4;
const CLOCK_REALTIME_COARSE: u64 = 5;
const CLOCK_MONOTONIC_COARSE: u64 = 6;
const CLOCK_BOOTTIME: u64 = 7;
const CLOCK_REALTIME_ALARM: u64 = 8;
const CLOCK_BOOTTIME_ALARM: u64 = 9;
// CLOCK_REALTIME plus the offset that `ADJ_TAI` sets.
const CLOCK_TAI: u64 = 11;

/// The clock that `clock_gettime` and `clock_getres` answer for the `clockid_t`
/// (an `int`) in `raw`. An alarm clock has the time and the resolution of the
/// clock it is based on (`alarm_clock_get_timespec`, `alarm_clock_getres`), if
/// there is an RTC that can wake the machine for it. Otherwise it stays the id
/// that [`clock_id_supported`] does not know: -EINVAL.
fn clock_to_read(raw: u64) -> u64 {
    let rtcdev = narf_filesystem::rtc_class::alarmtimer_rtcdev;
    match u64::from(raw as u32) {
        CLOCK_REALTIME_ALARM if rtcdev() => CLOCK_REALTIME,
        CLOCK_BOOTTIME_ALARM if rtcdev() => CLOCK_BOOTTIME,
        id => id,
    }
}

/// The clock ids this kernel can actually answer — the single list behind
/// both `clock_gettime` and `clock_getres`.
///
/// They used to carry separate lists, and the shorter one belonged to
/// `clock_getres`: it refused `CLOCK_PROCESS_CPUTIME_ID`,
/// `CLOCK_THREAD_CPUTIME_ID` and the two `_COARSE` clocks that
/// `clock_gettime` serves. Refused, moreover, by returning the old
/// `invalid_op()` — value 0, i.e. success on the Linux ABI — with the
/// caller's `struct timespec` left untouched.
///
/// Ids outside this set (the negative dynamic-clock ids that address a PTP
/// device) are -EINVAL, which is what `clockid_to_kclock` returning NULL
/// produces in `kernel/time/posix-timers.c`. The alarm clocks are answered as
/// other clocks ([`clock_to_read`]).
fn clock_id_supported(id: u64) -> bool {
    matches!(
        id,
        CLOCK_REALTIME
            | CLOCK_REALTIME_COARSE
            | CLOCK_MONOTONIC
            | CLOCK_MONOTONIC_RAW
            | CLOCK_MONOTONIC_COARSE
            | CLOCK_BOOTTIME
            | CLOCK_TAI
            | CLOCK_PROCESS_CPUTIME_ID
            | CLOCK_THREAD_CPUTIME_ID
    )
}

// ── POSIX CPU clocks encoded in a negative clockid_t ─────────────────
//
// `include/linux/posix-timers_types.h`: `CPUCLOCK_PID(c) = ~(c >> 3)`,
// `CPUCLOCK_PERTHREAD_MASK = 4`, `CPUCLOCK_WHICH(c) = c & 3` with PROF = 0,
// VIRT = 1, SCHED = 2 (`CPUCLOCK_MAX` = 3). A negative id whose low three
// bits are `CLOCKFD` (3) is a dynamic (PTP/fd) clock instead
// (`clockid_to_kclock`). glibc's `clock_getcpuclockid` /
// `pthread_getcpuclockid` hand these to clock_gettime.
const CPUCLOCK_PERTHREAD_MASK: i32 = 4;
pub(crate) const CPUCLOCK_CLOCK_MASK: i32 = 3;
pub(crate) const CPUCLOCK_VIRT: i32 = 1;
const CPUCLOCK_SCHED: i32 = 2;
const CPUCLOCK_MAX: i32 = 3;
const CLOCKFD: i32 = 3;
const CLOCKFD_MASK: i32 = CPUCLOCK_PERTHREAD_MASK | CPUCLOCK_CLOCK_MASK;

/// Is `id` (a `clockid_t`) a POSIX CPU clock? `clockid_to_kclock`:
/// `id < 0 && (id & CLOCKFD_MASK) != CLOCKFD`.
pub(crate) fn is_cpu_clock(id: i32) -> bool {
    id < 0 && (id & CLOCKFD_MASK) != CLOCKFD
}

/// The task a CPU clock samples, after `pid_for_clock`.
#[derive(Clone, Copy)]
pub(crate) enum CpuClockTarget {
    /// One thread (`CPUCLOCK_PERTHREAD`).
    Thread(u64),
    /// A whole process; the task is a member of it.
    Process(u64),
}

/// `pid_for_clock(clock, gettime)` (kernel/time/posix-cpu-timers.c:57) for a
/// clock id `is_cpu_clock` accepted. `None` is -EINVAL at every call site.
///
/// * `CPUCLOCK_WHICH >= CPUCLOCK_MAX` names no clock.
/// * pid 0 is the caller's thread / the caller's process.
/// * Otherwise `find_vpid(pid)`: a thread clock needs `pid_task(PIDTYPE_PID)`
///   in the caller's own thread group — a sibling's tid is fine, another
///   process's thread is not. A process clock needs a thread-group leader's
///   pid (`pid_has_task(PIDTYPE_TGID)`), except that clock_gettime (only)
///   accepts the caller's own tid for its own process.
pub(crate) fn cpu_clock_target(caller: u64, clock: i32, gettime: bool) -> Option<CpuClockTarget> {
    if clock & CPUCLOCK_CLOCK_MASK >= CPUCLOCK_MAX {
        return None;
    }
    let thread = clock & CPUCLOCK_PERTHREAD_MASK != 0;
    let upid = !(clock >> 3);
    if upid == 0 {
        return Some(if thread {
            CpuClockTarget::Thread(caller)
        } else {
            CpuClockTarget::Process(caller)
        });
    }
    let task = find_task_by_vpid(caller, upid)?;
    if thread {
        return same_thread_group(task, caller).then_some(CpuClockTarget::Thread(task));
    }
    if gettime && task == caller {
        return Some(CpuClockTarget::Process(caller));
    }
    (process_state_key(task) == task).then_some(CpuClockTarget::Process(task))
}

/// Sample a CPU clock (`cpu_clock_sample` / `cpu_clock_sample_group`) in ns:
/// `CPUCLOCK_VIRT` is utime, `CPUCLOCK_PROF` and `CPUCLOCK_SCHED` are
/// utime + stime. NARF's accounting is exact, so the scheduler runtime
/// Linux keeps separately for `CPUCLOCK_SCHED` (`sum_exec_runtime`) is the
/// same sum; both exclude interrupt time, as `IRQ_TIME_ACCOUNTING` does.
/// A process clock sums the whole thread group (`thread_group_cputime`).
pub(crate) fn cpu_clock_sample_ns(caller: u64, target: CpuClockTarget, which: i32) -> u64 {
    let times = match target {
        CpuClockTarget::Thread(t) => thread_cpu_times(t),
        CpuClockTarget::Process(t) if same_thread_group(t, caller) => process_cpu_times(caller),
        CpuClockTarget::Process(t) => process_cpu_times(process_state_key(t)),
    };
    if which == CPUCLOCK_VIRT {
        times.utime_ns
    } else {
        times.total_ns()
    }
}

/// `posix_cpu_clock_getres`: `(NSEC_PER_SEC + HZ - 1) / HZ`, or 1 ns for
/// CPUCLOCK_SCHED.
pub(crate) fn cpu_clock_res_ns(clock: i32) -> u64 {
    if clock & CPUCLOCK_CLOCK_MASK == CPUCLOCK_SCHED {
        1
    } else {
        1_000_000_000_u64.div_ceil(CLK_TCK_HZ)
    }
}

// ── I/O Priority (ioprio_set / ioprio_get) ─────────────────────────
//
// Keyed PER TASK, as in Linux, where `ioprio` lives in `task_struct->
// io_context` and the `which` argument only selects WHICH TASKS to visit
// (block/ioprio.c: `set_task_ioprio(p, ioprio)` per task).
//
// The previous key was the `(which, who)` tuple itself, which made the
// three scopes disjoint stores rather than three views of one value: an
// `ioprio_set(IOPRIO_WHO_PROCESS, pid)` was invisible to an
// `ioprio_get(IOPRIO_WHO_PGRP, pgid)` covering that same process, because
// they landed on different keys. That is not a missing feature, it is a
// wrong answer — and it could not be fixed without re-keying first.
static IOPRIO_TABLE: narf_lib::sync::IrqSafeSpinLock<
    Option<BTreeMap<u64, alloc::sync::Arc<core::sync::atomic::AtomicU32>>>,
> = narf_lib::sync::IrqSafeSpinLock::new(None);
static IOPRIO_ROWS: AtomicUsize = AtomicUsize::new(0);

/// Linux's default when a task has no io_context: `IOPRIO_CLASS_BE` in the
/// class field with priority 4 (`IOPRIO_NORM`).
const IOPRIO_DEFAULT: u32 = (2u32 << 13) | 4;

/// Initialise the per-task ioprio registry.
///
/// Now that the table is keyed by TASK rather than by the `(which, who)`
/// argument tuple, it is per-task state like PGID/SID/rlimits and belongs
/// in `init_per_task_state` with them — without that a value set by one
/// kernel-test leaks into every later one, which is exactly what the
/// tuple-keyed version's obscurity had been hiding.
pub fn ioprio_init() {
    *IOPRIO_TABLE.lock() = Some(BTreeMap::new());
    IOPRIO_ROWS.store(0, core::sync::atomic::Ordering::Release);
}

/// Read the task's current Linux I/O-priority word. An absent `io_context`
/// has the normal best-effort/default priority.
fn ioprio_of_task(task: u64) -> u32 {
    if IOPRIO_ROWS.load(core::sync::atomic::Ordering::Acquire) == 0 {
        return IOPRIO_DEFAULT;
    }
    IOPRIO_TABLE
        .lock()
        .as_ref()
        .and_then(|m| m.get(&task).cloned())
        .map(|value| value.load(core::sync::atomic::Ordering::Acquire))
        .unwrap_or(IOPRIO_DEFAULT)
}

/// `get_current_ioprio`: what `ioprio_set` gave the calling task, or by its
/// scheduling policy and nice value (`task_nice_ioclass`,
/// `task_nice_ioprio`).
pub(crate) fn current_ioprio() -> u16 {
    const CLASS_SHIFT: u32 = 13;
    let task = current_task_id();
    let given = if IOPRIO_ROWS.load(core::sync::atomic::Ordering::Acquire) == 0 {
        0
    } else {
        IOPRIO_TABLE
            .lock()
            .as_ref()
            .and_then(|m| m.get(&task))
            .map_or(0, |v| v.load(core::sync::atomic::Ordering::Acquire))
    };
    if given >> CLASS_SHIFT != 0 {
        return given as u16;
    }
    let class = match sched_policy_of(task).0 {
        // SCHED_FIFO, SCHED_RR, SCHED_DEADLINE.
        1 | 2 | 6 => 1,
        // SCHED_IDLE.
        5 => 3,
        _ => 2,
    };
    let level = (nice_of_task(task) + 20).clamp(0, 39) / 5;
    ((class << CLASS_SHIFT) | level) as u16
}

/// Materialise/update a task's `io_context`. The Arc is load-bearing:
/// `clone(CLONE_IO)` installs the same Arc in parent and child, so a later
/// ioprio_set through either task is immediately visible through the other.
fn ioprio_set_task(task: u64, value: u32) {
    let shared = {
        let mut guard = IOPRIO_TABLE.lock();
        let map = guard.get_or_insert_with(BTreeMap::new);
        let new_row = !map.contains_key(&task);
        if new_row {
            // Publish before insertion while holding the table lock. A racing
            // exit that observes a non-zero count then blocks here and cannot
            // miss the row during cleanup.
            IOPRIO_ROWS.fetch_add(1, core::sync::atomic::Ordering::Release);
        }
        let shared = map
            .entry(task)
            .or_insert_with(|| {
                alloc::sync::Arc::new(core::sync::atomic::AtomicU32::new(IOPRIO_DEFAULT))
            })
            .clone();
        shared
    };
    shared.store(value, core::sync::atomic::Ordering::Release);
}

/// Linux `copy_io()`: share a pre-existing io_context for `CLONE_IO`, copy it
/// for an ordinary clone/fork, and leave the child context-less when the
/// parent had never allocated one.
fn ioprio_fork(parent: u64, child: u64, share_io: bool) {
    if IOPRIO_ROWS.load(core::sync::atomic::Ordering::Acquire) == 0 {
        return;
    }
    let parent_ctx = IOPRIO_TABLE
        .lock()
        .as_ref()
        .and_then(|m| m.get(&parent).cloned());
    let Some(parent_ctx) = parent_ctx else {
        return;
    };
    let child_ctx = if share_io {
        parent_ctx
    } else {
        alloc::sync::Arc::new(core::sync::atomic::AtomicU32::new(
            parent_ctx.load(core::sync::atomic::Ordering::Acquire),
        ))
    };
    let mut table = IOPRIO_TABLE.lock();
    let map = table.get_or_insert_with(BTreeMap::new);
    let new_row = !map.contains_key(&child);
    if new_row {
        IOPRIO_ROWS.fetch_add(1, core::sync::atomic::Ordering::Release);
    }
    map.insert(child, child_ctx);
}

fn ioprio_release(task: u64) {
    if IOPRIO_ROWS.load(core::sync::atomic::Ordering::Acquire) == 0 {
        return;
    }
    if IOPRIO_TABLE
        .lock()
        .as_mut()
        .and_then(|map| map.remove(&task))
        .is_some()
    {
        IOPRIO_ROWS.fetch_sub(1, core::sync::atomic::Ordering::Release);
    }
}

#[doc(hidden)]
pub fn __test_ioprio_set_task(task: u64, value: u32) {
    ioprio_set_task(task, value);
}

#[doc(hidden)]
pub fn __test_ioprio_of_task(task: u64) -> u32 {
    ioprio_of_task(task)
}

#[doc(hidden)]
pub fn __test_ioprio_fork(parent: u64, child: u64, share_io: bool) {
    ioprio_fork(parent, child, share_io);
}

// ── Signal delivery: pending + mask + delivery hook ────────────────
//
// Stage-4 round 2: kill / sigprocmask + a hook on the trap-return
// path that, for any int-0x80 from user mode, picks the lowest
// pending unmasked signal, looks up its handler in the SIGACTION
// table, and rewrites the trap frame so iretq lands at the user
// handler with `[saved_rip, signum]` synthesised on the user
// stack. The handler signature is `extern "C" fn(u32)` — `signum`
// is in `rdi` (SysV first integer arg), and a `ret` pops the
// saved_rip we pushed and resumes the trapped code.
//
// Storage shape mirrors SIGACTION_TABLE: BTreeMap<task_id, u64
// bitmask>. Two tables: pending signals (set by `kill`) and the
// per-task block mask (modified by `sigprocmask`). Linux _NSIG = 64.
// NARF stores signal N at bit N-1 — IDENTICAL to the userspace
// `sigset_t` convention — so a u64 holds the full valid range 1..=64
// (SIGRTMAX = 64 included, which stress-ng --sigrt installs handlers
// for). Because the internal and ABI layouts match, the sigset ABI
// boundaries copy the mask through verbatim: no `<<1`/`>>1` shim, and
// no "bit 0 is the null signal" hazard — signal 0 simply has no bit.
// Use `sig_bit`/`sig_from_bit` at every conversion so the mapping
// lives in exactly one place.

/// Bit mask for `signum` in the NARF pending/mask u64 (signal N → bit
/// N-1). `signum` must be in 1..=64; out-of-range yields 0 (no bit).
#[inline]
pub(crate) fn sig_bit(signum: u32) -> u64 {
    if signum == 0 || signum > 64 {
        0
    } else {
        1u64 << (signum - 1)
    }
}

/// Signal number of the lowest set bit in `bits` (bit N-1 → signal N),
/// or 0 when `bits` is empty. Inverse of `sig_bit` for the low bit.
#[inline]
pub(crate) fn sig_from_bit(bits: u64) -> u32 {
    if bits == 0 {
        0
    } else {
        bits.trailing_zeros() + 1
    }
}

const SIGNAL_TABLE_BUCKETS: usize = 64;

#[repr(align(64))]
pub(crate) struct SignalBitsBucket {
    values: narf_lib::sync::IrqSafeSpinLock<Option<BTreeMap<u64, u64>>>,
}

impl SignalBitsBucket {
    const fn new() -> Self {
        Self {
            values: narf_lib::sync::IrqSafeSpinLock::new(None),
        }
    }
}

type SignalBitsTable = [SignalBitsBucket; SIGNAL_TABLE_BUCKETS];

pub(crate) static SIGNAL_PENDING: SignalBitsTable =
    [const { SignalBitsBucket::new() }; SIGNAL_TABLE_BUCKETS];
/// Number of tasks whose pending bitmap is non-zero. Syscall return uses this
/// as an exact global inactive gate before resolving the current task and
/// taking its signal-table shard lock.
static SIGNAL_PENDING_TASKS: AtomicUsize = AtomicUsize::new(0);
static SIGNAL_READABLE_GEN: SignalBitsTable =
    [const { SignalBitsBucket::new() }; SIGNAL_TABLE_BUCKETS];
/// Per-task generation bumped on EVERY signal raise (unlike SIGNAL_READABLE_GEN,
/// which bumps only on the empty->non-empty transition and also feeds the
/// signalfd EPOLLET edge token). A poll/epoll park snapshots this before its
/// scan (beside `epoll_park_gen`) and the park routine re-checks it after
/// registering the signal waker: a raise in the scan->register window (which
/// `is_signal_pending`'s block-filter misses for a BLOCKED signal a signalfd
/// reads) advances the generation and forces a re-execution instead of a park
/// on the ~10 ms lost-wake backstop. Edge, not level, so a STANDING
/// blocked-pending signal with no fresh raise never spins.
static SIGNAL_RAISE_GEN: SignalBitsTable =
    [const { SignalBitsBucket::new() }; SIGNAL_TABLE_BUCKETS];

#[inline]
fn signal_bits_bucket(task: u64) -> usize {
    // Task IDs are monotonic and already carry entropy in their low bits.
    task as usize & (SIGNAL_TABLE_BUCKETS - 1)
}

#[inline]
fn signal_bits_get_opt(table: &SignalBitsTable, task: u64) -> Option<u64> {
    table[signal_bits_bucket(task)]
        .values
        .lock()
        .as_ref()
        .and_then(|map| map.get(&task).copied())
}

#[inline]
fn signal_bits_get(table: &SignalBitsTable, task: u64) -> u64 {
    signal_bits_get_opt(table, task).unwrap_or(0)
}

fn signal_bits_clear(table: &SignalBitsTable) {
    for bucket in table {
        *bucket.values.lock() = Some(BTreeMap::new());
    }
}

fn signal_bits_remove(table: &SignalBitsTable, task: u64) {
    if let Some(map) = table[signal_bits_bucket(task)].values.lock().as_mut() {
        map.remove(&task);
    }
}

fn signal_bits_contains(table: &SignalBitsTable, task: u64) -> bool {
    table[signal_bits_bucket(task)]
        .values
        .lock()
        .as_ref()
        .is_some_and(|map| map.contains_key(&task))
}

fn signal_bits_update<R>(
    table: &SignalBitsTable,
    task: u64,
    update: impl FnOnce(&mut u64) -> R,
) -> Option<R> {
    let mut values = table[signal_bits_bucket(task)].values.lock();
    let slot = values.as_mut()?.entry(task).or_insert(0);
    Some(update(slot))
}

fn signal_bits_update_or_init<R>(
    table: &SignalBitsTable,
    task: u64,
    update: impl FnOnce(&mut u64) -> R,
) -> R {
    let mut values = table[signal_bits_bucket(task)].values.lock();
    let slot = values
        .get_or_insert_with(BTreeMap::new)
        .entry(task)
        .or_insert(0);
    update(slot)
}

fn signal_bits_update_existing<R>(
    table: &SignalBitsTable,
    task: u64,
    update: impl FnOnce(&mut u64) -> R,
) -> Option<R> {
    let mut values = table[signal_bits_bucket(task)].values.lock();
    let slot = values.as_mut()?.get_mut(&task)?;
    Some(update(slot))
}

#[inline]
fn note_pending_transition(before: u64, after: u64) {
    if before == 0 && after != 0 {
        // Publish while the shard remains locked. A reader which observes the
        // non-zero count then either sees the bit or waits for this lock.
        SIGNAL_PENDING_TASKS.fetch_add(1, Ordering::Release);
    } else if before != 0 && after == 0 {
        let previous = SIGNAL_PENDING_TASKS.fetch_sub(1, Ordering::Release);
        debug_assert!(previous != 0, "pending-signal task count underflow");
    }
}

fn pending_signal_bits_update<R>(task: u64, update: impl FnOnce(&mut u64) -> R) -> Option<R> {
    let (result, added) = {
        let mut values = SIGNAL_PENDING[signal_bits_bucket(task)].values.lock();
        let slot = values.as_mut()?.entry(task).or_insert(0);
        let before = *slot;
        let result = update(slot);
        note_pending_transition(before, *slot);
        (result, *slot & !before)
    };
    note_pending_added(task, added);
    Some(result)
}

fn pending_signal_bits_update_or_init<R>(task: u64, update: impl FnOnce(&mut u64) -> R) -> R {
    let (result, added) = {
        let mut values = SIGNAL_PENDING[signal_bits_bucket(task)].values.lock();
        let slot = values
            .get_or_insert_with(BTreeMap::new)
            .entry(task)
            .or_insert(0);
        let before = *slot;
        let result = update(slot);
        note_pending_transition(before, *slot);
        (result, *slot & !before)
    };
    note_pending_added(task, added);
    result
}

fn pending_signal_bits_update_existing<R>(
    task: u64,
    update: impl FnOnce(&mut u64) -> R,
) -> Option<R> {
    let (result, added) = {
        let mut values = SIGNAL_PENDING[signal_bits_bucket(task)].values.lock();
        let slot = values.as_mut()?.get_mut(&task)?;
        let before = *slot;
        let result = update(slot);
        note_pending_transition(before, *slot);
        (result, *slot & !before)
    };
    note_pending_added(task, added);
    Some(result)
}

/// `signal_wake_up`'s `TIF_SIGPENDING` half for bits just added to pending
/// set `key`, published after the bits themselves (the set's lock has been
/// released), so a return to user that consumes the hint and then reads the
/// set cannot miss them.
///
/// A private set hints its thread. A shared set needs no hint for ordinary
/// signals: `complete_group_signal` selects the thread that takes it and sets
/// that thread's `signal_delivery_notified`, which the return gate also reads
/// (other threads may not take a shared handler signal). Unblockable bits are
/// takeable by any thread, so they hint the whole group. Allocation- and
/// reference-free: IRQ-context raises reach here too.
#[inline]
fn note_pending_added(key: u64, added: u64) {
    if added == 0 {
        return;
    }
    if key & SHARED_PENDING_KEY_BIT == 0 {
        signal_hint_task(key);
    } else if added & UNBLOCKABLE_MASK != 0 {
        let leader = key & !SHARED_PENDING_KEY_BIT;
        let tgid = task_to_pid_raw(leader).unwrap_or(leader);
        signal_hint_task(leader);
        for_each_group_member(tgid, |member| {
            signal_hint_task(member);
            true
        });
    }
}

/// Set `task`'s `TIF_SIGPENDING` hint (see [`UserTaskCtx::sigpending`]). A
/// task without a registered `Task` (kernel-test fixtures) has no hint; its
/// return path takes the table-driven check unconditionally.
#[inline]
pub(crate) fn signal_hint_task(task: u64) {
    let _ = crate::task::with_task_ref(task, |t| t.uctx.sigpending.store(true, Ordering::Release));
}

/// Test view of the hint: `None` for a task with no registered `Task`.
#[cfg(feature = "kernel-test")]
pub(crate) fn __test_signal_hint(task: u64) -> Option<bool> {
    crate::task::with_task_ref(task, |t| t.uctx.sigpending.load(Ordering::Acquire))
}

/// Test hook: clear the hint as a return to user would.
#[cfg(feature = "kernel-test")]
pub(crate) fn __test_signal_hint_clear(task: u64) {
    let _ = crate::task::with_task_ref(task, |t| t.uctx.sigpending.store(false, Ordering::Release));
}

/// The return-to-user gate on `uctx`: false only when no signal, shared-set
/// selection, stop or trap can need this thread's attention. Whoever makes a
/// stop or trap pending sets the hint (`crate::jobctl`).
#[inline]
fn signal_return_needs_work(uctx: &crate::user_task::UserTaskCtx) -> bool {
    uctx.sigpending.load(Ordering::Acquire) || uctx.signal_delivery_notified.load(Ordering::Acquire)
}

/// Whether `task` has a signal, stop or trap to take (`recalc_sigpending`). The
/// hint that [`signal_return_needs_work`] tests starts out set, so for a task
/// that has not been in user mode it says nothing.
pub(crate) fn has_work_before_user_mode(task: u64, uctx: &crate::user_task::UserTaskCtx) -> bool {
    uctx.signal_delivery_notified.load(Ordering::Acquire)
        || signal_pending_private(task) & !signal_mask_of(task) != 0
        || crate::jobctl::pending(task)
        || crate::group_exec::condemned(task)
}

#[cfg(feature = "kernel-test")]
pub(crate) fn __test_signal_return_needs_work(task: u64) -> Option<bool> {
    crate::task::with_task_ref(task, |t| signal_return_needs_work(&t.uctx))
}

fn pending_signal_bits_remove(task: u64) {
    let mut values = SIGNAL_PENDING[signal_bits_bucket(task)].values.lock();
    if values
        .as_mut()
        .and_then(|map| map.remove(&task))
        .is_some_and(|bits| bits != 0)
    {
        note_pending_transition(1, 0);
    }
}

fn pending_signal_bits_clear() {
    for bucket in &SIGNAL_PENDING {
        *bucket.values.lock() = Some(BTreeMap::new());
    }
    SIGNAL_PENDING_TASKS.store(0, Ordering::Release);
}

/// Test hook: expose only shard identity so signal smokes can guarantee they
/// exercise independent task buckets.
#[doc(hidden)]
pub fn __test_signal_bucket_index(task: u64) -> usize {
    signal_bits_bucket(task)
}

// ── Per-task CPU-time accounting (getrusage / times / wait4 / /proc) ──
//
// Every thread's utime/stime is the scheduler's exact transition-based
// accounting (`narf_scheduler::cputime`, Linux `kernel/sched/cputime.c`
// vtime with IRQ_TIME_ACCOUNTING): user spans end at each trap or syscall
// from user mode, kernel spans at each return to it, and the off-CPU time of
// a parked or preempted task, interrupt time and idle are never charged.
// `crate::task::Task::cputime` holds it; `Task::process_cputime` is the
// thread group's `signal_struct` (released threads and reaped children).
//
// These accessors are what the syscall and /proc layers read:
//
// * `thread_cpu_times` — CLOCK_THREAD_CPUTIME_ID;
// * `process_cpu_times` — times(), CLOCK_PROCESS_CPUTIME_ID (Linux
//   `thread_group_cputime_adjusted`);
// * `children_cpu_times` — tms_cutime/cstime;
// * `rusage_of_*` — getrusage and wait4, with the switches, faults, block
//   I/O and peak memory;
// * `proc_stat_usage` — `/proc/<pid>/stat` and `/proc/<pid>/task/<tid>/stat`;
// * `account_reaped_child` — the `wait_task_zombie` fold.

/// Task creation timestamp (`start_boottime`, in ns) — /proc/[pid]/stat field 22
/// (starttime, in USER_HZ ticks since boot). Recorded by
/// `Task::new_registered`, swept with the other per-task tables.
static TASK_START_NS: narf_lib::sync::IrqSafeSpinLock<Option<BTreeMap<u64, u64>>> =
    narf_lib::sync::IrqSafeSpinLock::new(None);

/// Record `tid`'s creation time. Called from `Task::new_registered`.
pub(crate) fn record_task_start_ns(tid: u64) {
    let now = narf_scheduler::narf_time::boottime_ns();
    let mut g = TASK_START_NS.lock();
    g.get_or_insert_with(BTreeMap::new)
        .entry(tid)
        .or_insert(now);
}

fn task_start_ns(tid: u64) -> u64 {
    TASK_START_NS
        .lock()
        .as_ref()
        .and_then(|m| m.get(&tid).copied())
        .unwrap_or(0)
}

/// When `tid` was created, in ticks since boot, as the time namespace of the
/// task that reads `/proc` has it: `nsec_to_clock_t(timens_add_boottime_ns(
/// task->start_boottime))`.
fn seen_start_ticks(tid: u64) -> u64 {
    // USER_HZ = 100 → 10ms per tick.
    const NS_PER_TICK: u64 = 10_000_000;
    let boottime = narf_scheduler::narf_time::hrtimer::ClockId::Boottime;
    crate::time_ns::shifted(boottime, task_start_ns(tid)) / NS_PER_TICK
}

/// `utime`/`stime` of thread `task` (a TaskId), including its open span.
pub fn thread_cpu_times(task: u64) -> narf_scheduler::TaskTimes {
    crate::task::cpu_times(task)
}

/// `utime`/`stime` of the thread group `task` belongs to: every member,
/// live or already released. A synthetic identity with no registered task
/// reads as zero.
pub fn process_cpu_times(task: u64) -> narf_scheduler::TaskTimes {
    crate::task::process_cputime_of(task).map_or_else(Default::default, |group| group.group())
}

/// `cutime`/`cstime` of the thread group `task` belongs to: reaped children
/// and everything they had collected from their own reaped children.
pub fn children_cpu_times(task: u64) -> narf_scheduler::TaskTimes {
    crate::task::process_cputime_of(task).map_or_else(Default::default, |group| group.children())
}

/// What `struct rusage` reports, before it is laid out for the user.
#[derive(Clone, Copy, Debug, Default)]
pub struct Rusage {
    pub(crate) usage: crate::proc_cpu_time::Usage,
    pub(crate) read_bytes: u64,
    pub(crate) write_bytes: u64,
    /// `maxrss`.
    pub(crate) peak_pages: u64,
}

impl Rusage {
    /// `ru_utime` and `ru_stime`.
    pub fn times(&self) -> narf_scheduler::TaskTimes {
        self.usage.times
    }
}

/// `get_mm_hiwater_rss` of the address space `task` has now, 0 for none.
fn peak_resident_pages(task: u64) -> u64 {
    let space = narf_scheduler::address_space_of_live(narf_scheduler::TaskId(task)).or_else(|| {
        (task == current_task_id())
            .then(narf_scheduler::current_address_space)
            .flatten()
    });
    space.map_or(0, |space| space.memory_stats().peak_resident_pages)
}

/// `getrusage(RUSAGE_THREAD)`.
fn rusage_of_thread(task: u64) -> Rusage {
    let Some(thread) = crate::task::task_get(task) else {
        return Rusage::default();
    };
    let (read_bytes, write_bytes) = thread.storage_io.bytes();
    let (_, peak) = thread.process_cputime.group_usage();
    Rusage {
        usage: crate::proc_cpu_time::Usage::of_thread(&thread.cputime),
        read_bytes,
        write_bytes,
        peak_pages: peak.max(peak_resident_pages(task)),
    }
}

/// `getrusage(RUSAGE_SELF)` of the process `task` belongs to.
fn rusage_of_process(task: u64) -> Rusage {
    let Some(thread) = crate::task::task_get(task) else {
        return Rusage::default();
    };
    let (read_bytes, write_bytes) = thread.io_group.storage.bytes();
    let (usage, peak) = thread.process_cputime.group_usage();
    Rusage {
        usage,
        read_bytes,
        write_bytes,
        peak_pages: peak.max(peak_resident_pages(task)),
    }
}

/// `getrusage(RUSAGE_CHILDREN)` of the process `task` belongs to.
fn rusage_of_children(task: u64) -> Rusage {
    let Some(thread) = crate::task::task_get(task) else {
        return Rusage::default();
    };
    let io = thread.io_group.children();
    let (usage, peak_pages) = thread.process_cputime.children_usage();
    Rusage {
        usage,
        read_bytes: io.read_bytes,
        write_bytes: io.write_bytes,
        peak_pages,
    }
}

/// `RUSAGE_BOTH` of the process whose visible pid is `pid`: its group plus
/// its reaped children — what `wait4` reports for it.
fn rusage_both_of_pid(pid: u64) -> Rusage {
    let Some(thread) = leader_of_pid(pid) else {
        return Rusage::default();
    };
    let io = thread.io_group.snapshot();
    let (usage, peak) = thread.process_cputime.both_usage();
    Rusage {
        usage,
        read_bytes: io.read_bytes,
        write_bytes: io.write_bytes,
        peak_pages: peak.max(peak_resident_pages(thread.tid)),
    }
}

/// The task, perhaps a zombie, of the process whose visible pid is `pid`. Fork
/// mints the two numbers separately. One without a pid of its own goes by its
/// TaskId.
fn leader_of_pid(pid: u64) -> Option<Arc<crate::task::Task>> {
    crate::task::task_get(pid_to_task_raw(pid).unwrap_or(pid))
}

/// `task`'s process gives up its address space, whose peak counts for the
/// process from then on (`setmax_mm_hiwater_rss(&sig->maxrss, mm)`).
pub(crate) fn note_peak_memory(task: u64) {
    if let Some(group) = crate::task::process_cputime_of(task) {
        group.leave_address_space(peak_resident_pages(task));
    }
}

/// Timer-trap-safe `(user_ns, kernel_ns)` for `task`. `None` on lock
/// contention.
///
/// The split is the discriminator when a process burns tens of seconds
/// before it starts serving: overwhelmingly USER time is compute the
/// kernel cannot help with (llvmpipe/LLVM under a software renderer),
/// while a large KERNEL share names the syscall or fault path as the
/// cost, which IS ours.
#[cfg(feature = "unix-latency-trace")]
pub fn cpu_split_ns_try(task: u64) -> Option<(u64, u64)> {
    let times = crate::task::cpu_times_try(task)?;
    Some((times.utime_ns, times.stime_ns))
}

/// Test hook: charge user CPU time to a registered stand-in task (the
/// production path only ever charges the running task, through the
/// scheduler). Returns false for an unregistered tid.
#[doc(hidden)]
pub fn __test_account_cpu_ns(task: u64, delta_ns: u64) -> bool {
    crate::task::__test_add_cpu_ns(task, delta_ns, 0)
}

/// Test hook: charge system CPU time to a registered stand-in task.
#[doc(hidden)]
pub fn __test_account_kernel_ns(task: u64, delta_ns: u64) -> bool {
    crate::task::__test_add_cpu_ns(task, 0, delta_ns)
}

/// Test hook: zero a registered task's own CPU time.
#[doc(hidden)]
pub fn __test_reset_cpu_times_for(task: u64) {
    crate::task::__test_reset_cpu_ns(task);
}

/// Test hook: zero a registered task's group children total.
#[doc(hidden)]
pub fn __test_reset_children_times_for(task: u64) {
    if let Some(group) = crate::task::process_cputime_of(task) {
        group.__test_reset_children();
    }
}

// Compatibility fallback for synthetic/non-executor waiters. Real tasks keep
// this pointer in `UserTaskCtx` beside the other in-flight wait arguments,
// avoiding one global ordered-map insert/remove on every blocking wait.
static WAIT_RUSAGE_PTR: narf_lib::sync::IrqSafeSpinLock<Option<BTreeMap<u64, u64>>> =
    narf_lib::sync::IrqSafeSpinLock::new(None);

fn set_wait_rusage_ptr(parent: u64, ptr: u64) {
    if let Some(uctx) = crate::user_task::current_user_task() {
        if current_task_id() == parent {
            // SAFETY: the current task owns its pinned UserTaskCtx throughout
            // this syscall and the field is atomic for resume-side access.
            unsafe { &*uctx }
                .wait_child_rusage_ptr
                .store(ptr, Ordering::Release);
            return;
        }
    }
    let mut g = WAIT_RUSAGE_PTR.lock();
    g.get_or_insert_with(BTreeMap::new).insert(parent, ptr);
}

fn take_wait_rusage_ptr(parent: u64) -> u64 {
    if let Some(uctx) = crate::user_task::current_user_task() {
        if current_task_id() == parent {
            // SAFETY: same current-task lifetime contract as the setter.
            return unsafe { &*uctx }
                .wait_child_rusage_ptr
                .swap(0, Ordering::AcqRel);
        }
    }
    let mut g = WAIT_RUSAGE_PTR.lock();
    g.as_mut().and_then(|m| m.remove(&parent)).unwrap_or(0)
}

/// Reaping `child` (a visible pid) from the waiting task `parent` (a
/// TaskId): Linux `wait_task_zombie` adds what the child's thread group used,
/// and what its own reaped children did, to what the parent's children used.
/// Returns that `RUSAGE_BOTH` sum for wait4/waitid's `struct rusage`. Call
/// before the child's task is released.
pub fn account_reaped_child(parent: u64, child: u64) -> Rusage {
    let both = rusage_both_of_pid(child);
    // `EXIT_TRACE`: a tracer took note of the exit, and the child's parent
    // still has to reap it.
    if HANDED_BACK.lock().contains_key(&child) {
        return both;
    }
    let (Some(parent), Some(child)) = (crate::task::task_get(parent), leader_of_pid(child)) else {
        return both;
    };
    if !Arc::ptr_eq(&parent.io_group, &child.io_group) {
        parent.io_group.add_reaped_child(child.io_group.snapshot());
        parent
            .process_cputime
            .add_children((both.usage, both.peak_pages));
    }
    both
}

/// Write a glibc `struct rusage` (18 i64s = 144 bytes) into user memory. The
/// fields that Linux does not maintain are zero. Linux reports a failed
/// wait4/waitid rusage copy as `EFAULT` after consuming the wait event, so
/// callers must propagate this result rather than treating it as best-effort.
fn write_rusage(out_ptr: u64, rusage: &Rusage) -> Result<(), u64> {
    let usage = &rusage.usage;
    let seconds = |ns: u64| ns / 1_000_000_000;
    let microseconds = |ns: u64| ns % 1_000_000_000 / 1_000;
    let words: [u64; RUSAGE_TOTAL_I64S] = [
        seconds(usage.times.utime_ns),
        microseconds(usage.times.utime_ns),
        seconds(usage.times.stime_ns),
        microseconds(usage.times.stime_ns),
        // ru_maxrss, in KiB.
        rusage.peak_pages * 4,
        0, // ru_ixrss
        0, // ru_idrss
        0, // ru_isrss
        usage.minor_faults,
        usage.major_faults,
        0, // ru_nswap
        // ru_inblock, ru_oublock: in sectors (`task_io_get_inblock`).
        rusage.read_bytes >> 9,
        rusage.write_bytes >> 9,
        0, // ru_msgsnd
        0, // ru_msgrcv
        0, // ru_nsignals
        usage.voluntary_switches,
        usage.involuntary_switches,
    ];
    let mut kbuf = [0u8; RUSAGE_TOTAL_I64S * 8];
    for (bytes, word) in kbuf.chunks_exact_mut(8).zip(words) {
        bytes.copy_from_slice(&word.to_ne_bytes());
    }
    // SAFETY: `out_ptr` is the user `struct rusage` pointer (non-zero,
    // checked by the caller); copy_to_user range-validates and SMAP-brackets
    // the 144-byte write.
    unsafe { copy_to_user(out_ptr, &kbuf) }
}

/// Queued-siginfo payloads for signals raised via rt_sigqueueinfo /
/// sigqueue: `(task, signum) -> FIFO of (si_code, si_value)`.
///
/// Linux semantics (signal(7)): STANDARD signals (1..=31) do not queue —
/// duplicates coalesce, so their slot holds at most ONE payload (the
/// latest wins, matching the collapsed pending bit). REALTIME signals
/// (32..=64) DO queue: each sigqueue(2) is an independent delivery with
/// its own `si_value`, delivered in FIFO order. The pending bitmask in
/// `SIGNAL_PENDING` still carries one bit per signum; consumers re-arm the
/// bit after draining one instance while more remain queued (atomically, in
/// the same bucket-locked step that pops the payload — see
/// `sigwait_take_locked`), so N queued RT signals
/// produce N deliveries instead of collapsing to one.
///
/// Drained on delivery (`default_signal_delivery`), by `rt_sigtimedwait`,
/// or by a `signalfd` read so a stale payload never attaches to a later
/// instance.
/// A queued signal's externally visible generic fields:
/// `(si_code, si_value, si_pid)`.
type SigqueuePayload = (i32, u64, u32);
/// A queued signal's siginfo.
#[derive(Clone, Copy, Debug)]
pub struct QueuedSiginfo {
    pub(crate) code: i32,
    pub(crate) value: u64,
    /// `si_pid`, or a timer's `si_tid`.
    pub(crate) pid: u32,
    pub(crate) uid: u32,
    pub(crate) extra: SiginfoExtra,
}

/// The one siginfo member some senders have on top. `si_code` does not say
/// which: a positive one overlaps other siginfo unions (notably
/// CLD_EXITED..CLD_DUMPED with POLL_IN..).
#[derive(Clone, Copy, Debug)]
pub(crate) enum SiginfoExtra {
    None,
    /// `si_band` of a signal generated by fasync/SIGIO.
    PollBand(u32),
    /// `si_overrun` of a POSIX timer's signal.
    TimerOverrun(u32),
    /// The whole `kernel_siginfo` of a signal put back with the siginfo it
    /// had (`send_signal_locked` of a siginfo from `ptrace_signal`), whatever
    /// its layout.
    Raw([u8; 48]),
}

impl QueuedSiginfo {
    pub(crate) const fn generic(code: i32, value: u64, pid: u32) -> Self {
        Self {
            code,
            value,
            pid,
            uid: 0,
            extra: SiginfoExtra::None,
        }
    }

    /// With the real user id of `task`, as the thread `to` sees it.
    pub(crate) fn with_user_of(self, task: u64, to: u64) -> Self {
        let uid = uid_to_user(to, read_uidgid(task).uid);
        Self { uid, ..self }
    }

    fn sender_with(to: u64, code: i32) -> Self {
        Self::from_task(current_task_id(), to, code)
    }

    fn from_task(task: u64, to: u64, code: i32) -> Self {
        let pid = task_to_pid_raw(task).unwrap_or(task);
        Self::generic(code, 0, report_pid_to(to, pid) as u32).with_user_of(task, to)
    }

    const fn sigpoll(code: i32, fd: i32, band: u32) -> Self {
        Self {
            code,
            value: fd as u32 as u64,
            pid: 0,
            uid: 0,
            extra: SiginfoExtra::PollBand(band),
        }
    }

    /// The signal of POSIX timer `id` (`SI_TIMER`).
    pub(crate) const fn timer(id: u32, value: u64, overrun: u32) -> Self {
        Self {
            code: -2,
            value,
            pid: id,
            uid: 0,
            extra: SiginfoExtra::TimerOverrun(overrun),
        }
    }

    const fn public_fields(self) -> SigqueuePayload {
        (
            self.code,
            self.value,
            match self.extra {
                SiginfoExtra::PollBand(band) => band,
                _ => self.pid,
            },
        )
    }

    /// `signum` with this siginfo, for the encoders that every way of taking a
    /// signal shares. `None` is the signal of an interval timer, which cannot
    /// queue one in its interrupt: SI_KERNEL, as `SEND_SIG_PRIV`.
    pub(crate) fn delivery(signum: u32, info: Option<Self>) -> SigDeliveryParams {
        let info = info.unwrap_or(Self::generic(SI_KERNEL, 0, 0));
        if let SiginfoExtra::Raw(raw) = info.extra {
            let mut params = SigDeliveryParams {
                signum,
                ..SigDeliveryParams::default()
            };
            let mut bytes = [0u8; 128];
            bytes[..48].copy_from_slice(&raw);
            params.set_siginfo_bytes(&bytes);
            return params;
        }
        let (si_pid, si_addr) = match info.extra {
            SiginfoExtra::None | SiginfoExtra::Raw(_) => (info.pid, 0),
            // The encoders take the band from `si_addr`.
            SiginfoExtra::PollBand(band) => (band, u64::from(band)),
            SiginfoExtra::TimerOverrun(overrun) => (info.pid, u64::from(overrun)),
        };
        SigDeliveryParams {
            signum,
            si_code: info.code,
            si_value: info.value,
            si_pid,
            si_uid: info.uid,
            si_addr,
            ..SigDeliveryParams::default()
        }
    }
}
/// What a sigwait consume yields: the delivered signum plus its queued payload
/// (`None` = a bit set with no siginfo, by an interval timer).
type SigwaitTaken = (u32, Option<QueuedSiginfo>);
/// A siginfo that waits to be taken with its signal (`struct sigqueue`).
#[derive(Debug)]
struct QueueEntry {
    /// In the order in which the set's signals were queued
    /// ([`PendingQueue::next_place`]).
    place: u64,
    info: QueuedSiginfo,
    /// What it costs the user it was sent to. One that a tracer handed back
    /// costs nothing, and neither does one that is `lost`.
    _charge: Option<crate::ucounts::Charge>,
    /// The user had no room for the siginfo. This stands for it until there is
    /// one to take with the signal.
    lost: bool,
}

type SigqueueMap = BTreeMap<(u64, u32), narf_lib::tcb_map::TcbQueue<QueueEntry>>;

/// What became of a signal that was sent (`__send_signal_locked`).
enum Sent {
    /// It was pending already, and is not queued twice (`legacy_queue`).
    Pending,
    Raised {
        /// Siginfos that wait in the set now.
        depth: usize,
        /// Nothing was pending in it before.
        was_empty: bool,
        /// Its siginfo found no room.
        lost: bool,
    },
    /// The user has too much queued, and it is a signal that must not go without
    /// its siginfo.
    Full,
}

impl Sent {
    /// `TRACE_SIGNAL_*`.
    const fn result(&self) -> SignalResult {
        match self {
            Self::Pending => SignalResult::AlreadyPending,
            Self::Raised { lost: true, .. } => SignalResult::LoseInfo,
            Self::Raised { lost: false, .. } => SignalResult::Delivered,
            Self::Full => SignalResult::OverflowFail,
        }
    }
}

const SIGQUEUE_BUCKETS: usize = 64;

#[repr(align(64))]
struct SigqueueBucket {
    values: narf_lib::sync::IrqSafeSpinLock<Option<SigqueueMap>>,
    /// What a signal raised without a siginfo from a timer interrupt costs its
    /// user, while it is pending (`sigqueue_alloc` of a `SEND_SIG_PRIV` signal),
    /// by pending set and signal. A row is made when a timer is set, so that the
    /// interrupt allocates nothing. Taken with `values` held.
    bare: narf_lib::sync::IrqSafeSpinLock<BTreeMap<(u64, u32), Option<crate::ucounts::Charge>>>,
    /// Changes under the lock.
    next_place: AtomicU64,
}

impl SigqueueBucket {
    const fn new() -> Self {
        Self {
            values: narf_lib::sync::IrqSafeSpinLock::new(None),
            bare: narf_lib::sync::IrqSafeSpinLock::new(BTreeMap::new()),
            // 0 is the front: `requeue_siginfo`.
            next_place: AtomicU64::new(1),
        }
    }
}

static SIGQUEUE_INFO: [SigqueueBucket; SIGQUEUE_BUCKETS] =
    [const { SigqueueBucket::new() }; SIGQUEUE_BUCKETS];

#[inline]
fn sigqueue_bucket(task: u64) -> usize {
    task as usize & (SIGQUEUE_BUCKETS - 1)
}

fn sigqueue_clear() {
    for bucket in &SIGQUEUE_INFO {
        *bucket.values.lock() = Some(BTreeMap::new());
        let bare = core::mem::take(&mut *bucket.bare.lock());
        drop(bare);
    }
}

#[doc(hidden)]
pub fn __test_sigqueue_bucket_index(task: u64) -> usize {
    sigqueue_bucket(task)
}

/// One pending set, with its siginfo queue locked: Linux's `sigpending` under
/// `siglock`.
///
/// A POSIX timer's signal is an entry in the queue like any other
/// (`k_itimer::sigq`), but it is kept with the timer: an expiry queues it in
/// hard IRQ, where nothing can be allocated. So the timers' side of that also
/// runs under this lock. Lock order: this, `posix_timer`'s table, then the
/// pending bits.
#[derive(Debug)]
pub(crate) struct PendingQueue {
    key: u64,
    infos: narf_lib::sync::IrqSafeSpinLockGuard<'static, Option<SigqueueMap>>,
}

impl PendingQueue {
    pub(crate) fn lock(key: u64) -> Self {
        let infos = SIGQUEUE_INFO[sigqueue_bucket(key)].values.lock();
        Self { key, infos }
    }

    pub(crate) fn key(&self) -> u64 {
        self.key
    }

    /// The place of a signal queued now: after everything queued before it.
    pub(crate) fn next_place(&self) -> u64 {
        SIGQUEUE_INFO[sigqueue_bucket(self.key)]
            .next_place
            .fetch_add(1, Ordering::Relaxed)
    }

    /// The place of the oldest siginfo a sender queued with `signum`.
    pub(crate) fn oldest(&self, signum: u32) -> Option<u64> {
        let queue = self.infos.as_ref()?.get(&(self.key, signum))?;
        queue.front().map(|entry| entry.place)
    }

    /// How many siginfos wait in the set.
    pub(crate) fn len(&self) -> usize {
        self.infos.as_ref().map_or(0, |map| {
            map.range((self.key, 0)..=(self.key, 64))
                .map(|(_, queue)| queue.len())
                .sum()
        })
    }

    pub(crate) fn is_pending(&self, signum: u32) -> bool {
        signal_bits_get(&SIGNAL_PENDING, self.key) & sig_bit(signum) != 0
    }

    /// Set `signum`'s pending bit and return whether the set was empty; `None`
    /// if the set is gone. Never allocates.
    pub(crate) fn raise(&self, signum: u32) -> Option<bool> {
        pending_signal_bits_update_existing(self.key, |slot| {
            let was_empty = *slot == 0;
            *slot |= sig_bit(signum);
            was_empty
        })
    }

    pub(crate) fn clear(&self, signum: u32) {
        let _ = pending_signal_bits_update_existing(self.key, |slot| *slot &= !sig_bit(signum));
        drop(self.take_bare(signum));
    }

    /// Make room for the charge of `signum` raised from a timer interrupt
    /// ([`Self::raise_bare`]).
    pub(crate) fn reserve_bare(&self, signum: u32) {
        let bucket = &SIGQUEUE_INFO[sigqueue_bucket(self.key)];
        bucket.bare.lock().entry((self.key, signum)).or_insert(None);
    }

    /// [`Self::raise`] from a timer interrupt for a thread of `user`: unless it
    /// is pending already, the signal counts for that user (`SigQ`) until it is
    /// taken or discarded. Never allocates and never drops a reference. Returns
    /// whether the set was empty, and whether the signal was pending already.
    pub(crate) fn raise_bare(
        &self,
        signum: u32,
        user: impl FnOnce() -> Option<crate::ucounts::Ucounts>,
    ) -> Option<(bool, bool)> {
        let (was_empty, was_set) = pending_signal_bits_update_existing(self.key, |slot| {
            let was = *slot;
            *slot |= sig_bit(signum);
            (was == 0, was & sig_bit(signum) != 0)
        })?;
        if !was_set {
            let bucket = &SIGQUEUE_INFO[sigqueue_bucket(self.key)];
            let mut bare = bucket.bare.lock();
            if let Some(slot @ None) = bare.get_mut(&(self.key, signum)) {
                // The limit does not hold for the kernel's own signals.
                *slot = user().and_then(|user| user.charge(crate::ucounts::Counted::Signals, None));
            }
        }
        Some((was_empty, was_set))
    }

    /// The charge of a pending `signum` that was raised bare, which is taken now
    /// or discarded.
    #[must_use]
    fn take_bare(&self, signum: u32) -> Option<crate::ucounts::Charge> {
        let bucket = &SIGQUEUE_INFO[sigqueue_bucket(self.key)];
        let mut bare = bucket.bare.lock();
        bare.get_mut(&(self.key, signum)).and_then(Option::take)
    }

    /// `__send_signal_locked` from `legacy_queue` on: queue `info`, unless
    /// `signum` is a standard signal that is pending already, and set the
    /// pending bit. The bit and the siginfo change under one lock, so whoever
    /// takes signals never sees one without the other.
    ///
    /// `user` is the one that the receiver belongs to and `limit` the receiver's
    /// RLIMIT_SIGPENDING. A signal that finds no room is sent without its
    /// siginfo, except a realtime signal that did not come from kill(2).
    fn send(
        &mut self,
        signum: u32,
        info: QueuedSiginfo,
        from_kernel: bool,
        user: &crate::ucounts::Ucounts,
        limit: u64,
    ) -> Sent {
        let standard = signum < SIGRT_QUEUE_MIN;
        if standard && signum != 9 && self.is_pending(signum) {
            return Sent::Pending;
        }
        let mut lost = false;
        // "Skip useless siginfo allocation for SIGKILL".
        if signum != 9 {
            let limit = (!standard || info.code < 0).then_some(limit);
            let charge = user.charge(crate::ucounts::Counted::Signals, limit);
            let place = self.next_place();
            lost = charge.is_none();
            if charge.is_some() {
                let queue = self.queue_of(signum);
                queue.retain(|entry| !entry.lost);
                queue.push_back(QueueEntry {
                    place,
                    info,
                    _charge: charge,
                    lost: false,
                });
            } else if !standard && !from_kernel && info.code != SI_USER {
                return Sent::Full;
            } else if !self.is_pending(signum) {
                self.queue_of(signum).push_back(QueueEntry {
                    place,
                    info: QueuedSiginfo::generic(SI_USER, 0, 0),
                    _charge: None,
                    lost: true,
                });
            }
        }
        let was_empty = self.set_bit(signum);
        Sent::Raised {
            depth: self.len(),
            was_empty,
            lost,
        }
    }

    fn queue_of(&mut self, signum: u32) -> &mut narf_lib::tcb_map::TcbQueue<QueueEntry> {
        let map = self.infos.get_or_insert_with(BTreeMap::new);
        map.entry((self.key, signum)).or_default()
    }

    /// Set the pending bit and return whether the set was empty.
    fn set_bit(&self, signum: u32) -> bool {
        pending_signal_bits_update_or_init(self.key, |slot| {
            let was_empty = *slot == 0;
            set_pending_signal_bit(slot, signum);
            was_empty
        })
    }

    fn pop(&mut self, signum: u32) -> Option<QueuedSiginfo> {
        let map = self.infos.as_mut()?;
        let queue = map.get_mut(&(self.key, signum))?;
        let info = queue.pop_front();
        if queue.is_empty() {
            map.remove(&(self.key, signum));
        }
        info.map(|entry| entry.info)
    }
}

/// `sig_get_ucounts` for a signal that `task` will get: `None` if its user has
/// RLIMIT_SIGPENDING of them.
pub(crate) fn charge_signal(task: u64) -> Option<crate::ucounts::Charge> {
    let limit = read_rlimit(task, RLIMIT_SIGPENDING).map_or(RLIM_INFINITY, |limit| limit.cur);
    let user = crate::cred::read(task, |cred| cred.ucounts.clone());
    user.charge(crate::ucounts::Counted::Signals, Some(limit))
}

/// Send `signum` to pending set `key` for the thread `target`, which may be
/// any of a process for its shared set.
fn send_signal(key: u64, target: u64, signum: u32, info: GroupSigInfo) -> Sent {
    let from_kernel = matches!(info, GroupSigInfo::Kernel);
    let info = match info {
        GroupSigInfo::Kernel => QueuedSiginfo::generic(SI_KERNEL, 0, 0),
        GroupSigInfo::Sender(code) => QueuedSiginfo::sender_with(target, code),
        GroupSigInfo::Queued(info) => info,
    };
    // Looked up without the set's lock. The charge itself is made under it.
    let user = crate::cred::read(target, |cred| cred.ucounts.clone());
    let limit = read_rlimit(target, RLIMIT_SIGPENDING).map_or(RLIM_INFINITY, |limit| limit.cur);
    PendingQueue::lock(key).send(signum, info, from_kernel, &user, limit)
}

/// Move `from`'s private pending signals to `to`, which has none: they are the
/// same thread on either side of an exec.
pub(crate) fn exec_move_private_pending(from: u64, to: u64) {
    let (bits, infos) = {
        let mut queue = PendingQueue::lock(from);
        let bits = signal_bits_get(&SIGNAL_PENDING, from);
        let mut infos = alloc::vec::Vec::new();
        for signum in 1..=64 {
            let waiting = queue
                .infos
                .as_mut()
                .and_then(|map| map.remove(&(from, signum)));
            infos.extend(waiting.map(|waiting| (signum, waiting)));
            queue.clear(signum);
        }
        (bits, infos)
    };
    if bits == 0 {
        return;
    }
    // The two sets may share a bucket, so one is unlocked before the other is
    // locked. Nobody else takes from either: `from` does not return to user
    // mode, and `to` waits for it to be gone.
    let mut queue = PendingQueue::lock(to);
    for (signum, waiting) in infos {
        for mut entry in waiting {
            entry.place = queue.next_place();
            queue.queue_of(signum).push_back(entry);
        }
    }
    pending_signal_bits_update_or_init(to, |slot| *slot |= bits);
}

/// First realtime signal at the KERNEL level (libc reserves the first few
/// for its own use, but queueing is a property of the kernel range).
const SIGRT_QUEUE_MIN: u32 = 32;

/// Test hook: queue a signal with this siginfo in pending set `key` and tell
/// nobody. Returns how many siginfos wait there, `None` if there was no room.
#[doc(hidden)]
pub(crate) fn __test_queue_signal(
    key: u64,
    signum: u32,
    si_code: i32,
    si_value: u64,
    si_pid: u32,
) -> Option<usize> {
    let info = QueuedSiginfo::generic(si_code, si_value, si_pid);
    match send_signal(key, key, signum, GroupSigInfo::Queued(info)) {
        Sent::Pending => Some(PendingQueue::lock(key).len()),
        Sent::Raised { depth, .. } => Some(depth),
        Sent::Full => None,
    }
}

/// Consume one in-`set` pending signal for `task`, popping its queued payload
/// and clearing (or re-arming, for a remaining RT instance) its pending bit —
/// ALL under the sigqueue bucket lock, so the pop+bit-update is atomic against
/// a racing [`PendingQueue::send`]. Returns `(signum, payload)` where
/// `payload` is `None` for a bit set with no queued siginfo (an interval
/// timer's signal); `None` overall when nothing in `set` is pending.
///
/// Lock order matches the sender: SIGQUEUE bucket (outer) → SIGNAL_PENDING
/// (inner).
///
/// Restarts the periodic timer the signal came from (`dequeue_signal`).
pub(crate) fn sigwait_take_locked(task: u64, set: u64) -> Option<SigwaitTaken> {
    take_signal_at(task, set, None)
}

/// [`sigwait_take_locked`] at `now` on every timer's clock, for tests; `None`
/// reads them.
pub(crate) fn take_signal_at(key: u64, set: u64, now: Option<u64>) -> Option<SigwaitTaken> {
    use crate::posix_timer::Turn;
    let mut queue = PendingQueue::lock(key);
    let candidates = signal_bits_get(&SIGNAL_PENDING, key) & set;
    if candidates == 0 {
        return None;
    }
    let signum = sig_from_bit(candidates);
    let (turn, timers_left) = crate::posix_timer::dequeue_signal(&queue, signum, now);
    let info = match turn {
        Turn::Timer(info) => Some(info),
        Turn::Bare => None,
        Turn::Sender => queue.pop(signum),
    };
    let bare = match info {
        None => queue.take_bare(signum),
        Some(_) => None,
    };
    // Still queued → keep the bit, so that the next wait gets the next one.
    // Under the lock, so a concurrent sender's store+set is fully ordered
    // against this.
    if !timers_left && queue.oldest(signum).is_none() {
        queue.clear(signum);
    }
    drop(queue);
    drop(bare);
    // After the bit was cleared: restarted before, ITIMER_REAL could expire and
    // have its new SIGALRM taken for the old one, and then nothing would restart
    // it again.
    crate::posix_timer::sigalrm_dequeued(key, signum, now);
    Some((signum, info))
}

/// Threshold above which a signal sender is asked to yield at syscall exit:
/// the target is this many payloads behind, so the producer has outrun the
/// consumer and should donate its CPU (stress-ng --sigrt's parent flooding
/// its 30 sigwaitinfo children; the graceful-shutdown `sival=0` marker must
/// find the children DRAINED and parked, or the nop-handler sigreturn chain
/// can consume it and the run never terminates). Linux gets the equivalent
/// pacing from preemptive multi-CPU scheduling; this is the cooperative
/// analogue, and it only triggers on genuinely backlogged floods.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
pub(crate) const SIGQUEUE_BACKPRESSURE_DEPTH: usize = 4;

/// Pop and return the OLDEST queued `(si_code, si_value, si_pid)` for
/// `(task, signum)`, if any. FIFO order preserves rt_sigqueueinfo
/// submission order for RT signals; standard signals hold at most one.
pub(crate) fn take_sigqueue_info(task: u64, signum: u32) -> Option<SigqueuePayload> {
    let info = PendingQueue::lock(task).pop(signum);
    info.map(QueuedSiginfo::public_fields)
}

/// True when more queued instances of `(task, signum)` remain after a
/// `take_sigqueue_info` pop.
pub(crate) fn sigqueue_more_queued(task: u64, signum: u32) -> bool {
    PendingQueue::lock(task).oldest(signum).is_some()
}

/// Drop every queued payload and its pending bit for `(task, signum)` when
/// the signal is consumed by an ignoring disposition (SIG_IGN / default-Ignore):
/// Linux "delivers" each queued ignored instance by discarding it, which
/// collapses to discarding the whole queue.
pub(crate) fn purge_sigqueue(task: u64, signum: u32) {
    let mut queue = PendingQueue::lock(task);
    if let Some(m) = queue.infos.as_mut() {
        m.remove(&(task, signum));
    }
    crate::posix_timer::discard_signal(&queue, signum);
    // Match the sender/consumer queue -> pending lock order. Clearing these
    // separately could leave a newly raised bit over a discarded payload.
    queue.clear(signum);
}

/// Wake condition for a task parked in `rt_sigtimedwait` on userspace
/// sigset `set` (bit N-1 = signal N — identical to `SIGNAL_PENDING`'s
/// layout). True when a signal IN the set is pending (block mask
/// deliberately ignored: sigwait consumes blocked signals — callers
/// block the set first, per sigwaitinfo(2)) or any OTHER deliverable
/// signal is pending (the re-executed syscall returns -EINTR and the
/// return-to-user hook delivers it).
pub(crate) fn sigwait_should_wake(task: u64, set: u64) -> bool {
    let pending = signal_pending_of(task);
    (pending & set) != 0 || is_signal_pending(task)
}

pub fn is_signal_pending(task_id: u64) -> bool {
    if crate::jobctl::pending(task_id) {
        // `signal_pending`: a stop or trap to take interrupts as a signal does.
        return true;
    }
    let pending = signal_pending_for_delivery(task_id);
    let mask = signal_bits_get(&SIGNAL_MASK, task_id);
    (pending & !mask) != 0
}

/// True when an unmasked pending signal can interrupt a blocking syscall.
///
/// A pending signal whose disposition is `SIG_IGN`, or whose default action
/// is Ignore (notably `SIGCHLD`), is still visible through `sigpending(2)` but
/// must not make `wait4(2)` return `EINTR`. Linux's signal wakeup path makes
/// the same distinction between pending bits and a signal that requires an
/// action. Keep `is_signal_pending` as the raw deliverability probe used by
/// diagnostics and signal consumption; blocking waits use this filtered form.
pub(crate) fn has_interrupting_signal(task_id: u64) -> bool {
    has_interrupting_signal_except(task_id, 0)
}

/// [`has_interrupting_signal`], leaving out the signals in `except`.
fn has_interrupting_signal_except(task_id: u64, except: u64) -> bool {
    if crate::jobctl::pending(task_id) {
        // A stop or trap to take: the call is interrupted, and restarts once it
        // is over (`signal_wake_up` from `task_set_jobctl_pending`).
        return true;
    }
    let pending = signal_pending_for_delivery(task_id);
    let mut deliverable = pending & !signal_mask_of(task_id) & !except;
    if deliverable != 0 && crate::ptrace::is_traced(task_id) {
        // Its tracer sees every signal, the ignored ones too.
        return true;
    }
    while deliverable != 0 {
        let signum = sig_from_bit(deliverable);
        deliverable &= !sig_bit(signum);
        let ignored = match sigaction_lookup_full(task_id, signum as usize) {
            Some(action) if action.handler > 1 => false,
            Some(action) if action.handler == 1 => true, // SIG_IGN
            _ => {
                default_signal_action(signum) == DefaultAction::Ignore
                    || default_action_is_not_for(task_id, signum)
            }
        };
        if !ignored {
            return true;
        }
    }
    false
}

static SIGNAL_MASK: SignalBitsTable = [const { SignalBitsBucket::new() }; SIGNAL_TABLE_BUCKETS];

/// fork/clone inheritance of the signal mask (Linux `copy_process`
/// copies `blocked` unconditionally, for threads and forks alike).
/// Without it a new thread starts with an EMPTY mask and takes
/// signals its creator had deliberately blocked.
pub(crate) fn signal_mask_fork(parent: u64, child: u64) {
    let Some(parent_mask) = signal_bits_get_opt(&SIGNAL_MASK, parent) else {
        return;
    };
    // Fork-ordering hazard: `do_clone3`/`sys_fork` spawn the child (making
    // it runnable) BEFORE this inheritance runs. musl always calls fork/
    // clone from inside its `__block_all_sigs` window, so `parent`'s LIVE
    // mask here is the transient all-blocked value — NOT the process's real
    // mask. The child's own `__restore_sigs` (which runs the instant it is
    // scheduled) sets the correct pre-fork mask. If we unconditionally
    // copied `parent`'s mask we would clobber that restore with all-blocked,
    // leaving the exec'd image with every application signal masked (SIGALRM
    // handlers never fire — the stress-ng --sigrt hang). So only SEED a
    // child that has not yet established a mask of its own: a raw clone that
    // never restores still inherits correctly, while a musl child that has
    // already restored keeps its authoritative value.
    let mut child_values = SIGNAL_MASK[signal_bits_bucket(child)].values.lock();
    if let Some(map) = child_values.as_mut() {
        map.entry(child).or_insert(parent_mask);
    }
}

/// Fused fork inheritance for signal state (F2 follow-on): the handler
/// table deep-copy (`sigaction_fork`) and the mask seed
/// (`signal_mask_fork`) in one call, so `do_fork` / `do_clone3` take one
/// signal-inheritance step instead of two. The two halves are unchanged
/// — in particular the mask is only SEEDED (see `signal_mask_fork`'s
/// hazard note): a child that already established a mask (musl
/// `__restore_sigs`) keeps its authoritative value.
pub(crate) fn signal_fork(parent: u64, child: u64) {
    sigaction_fork(parent, child);
    signal_mask_fork(parent, child);
}

/// SIGKILL(9)/SIGSTOP(19) can never be blocked — Linux silently strips
/// them from every mask install (`sigdelsetmask(&blocked, sigmask(
/// SIGKILL) | sigmask(SIGSTOP))`). NARF masks store signal N at bit N.
// SIGKILL(9)=bit 8, SIGSTOP(19)=bit 18 in the N-1 convention.
const UNBLOCKABLE_MASK: u64 = (1 << 8) | (1 << 18);

// Per-task flag recording whether the most recently delivered signal
// frame is the Linux `rt_sigframe` (restorer-based) layout. The Linux
// `rt_sigreturn` (x86_64 #15) takes no argument — the frame is found
// at the user RSP. NARF's own libc trampoline instead forwards the
// SigContext vaddr in arg0. We can't tell them apart at sigreturn time
// from registers alone (a restorer leaves arbitrary garbage in RDI),
// so we remember the delivery style here. `true` ⇒ resolve the frame
// from RSP; `false` ⇒ trust arg0.
/// Per-delivery sigreturn metadata. NARF's compact signal frame is not fully
/// self-describing, so the kernel records at delivery how `sys_sigreturn` must
/// read it back:
///   - `use_rsp`: resolve the frame from the user RSP (restorer-based
///     rt_sigframe) vs. trust arg0 (NARF's own libc trampoline).
///   - `is_rt`:   rt_sigframe (McContext at sc_vaddr+168) vs. legacy SigContext.
///     A wrong layout reads RIP from the wrong offset — landing on the frame's
///     `cs`/`ss` selector fields → control transfer to a corrupt address
///     (#UD/#GP). Mirrors deliver_signal's `want_siginfo || force_rt` exactly.
///   - `saved_mask`: the pre-handler signal mask to restore on return (POSIX),
///     undoing the delivery's auto-block. Every successful delivery fills it
///     after building the frame, including synchronous CPU faults.
///   - `interrupted_rsp`: stack pointer before the frame was installed. A
///     later delivery at or above this address proves a downward-growing
///     regular-stack frame was abandoned by `siglongjmp` instead of returned.
#[derive(Clone, Copy)]
pub(crate) struct SigReturnRecord {
    use_rsp: bool,
    is_rt: bool,
    saved_mask: Option<u64>,
    interrupted_rsp: u64,
    on_altstack: bool,
}

/// Per-task STACK of sigreturn records — one push per delivered handler, one
/// pop per `sys_sigreturn`. A STACK (not the former single slot) is REQUIRED
/// for nested handlers: a second signal delivered while the first handler runs
/// must not clobber the OUTER handler's frame layout. With a single slot the
/// inner delivery overwrote it, so the outer `sys_sigreturn` read RIP from the
/// wrong (rt vs legacy) offset and jumped to a corrupt address — the
/// intermittent stress-ng malloc `#GP`/SIGSEGV under SMP signal churn. Handler
/// returns are strictly LIFO, so a stack pops each frame's own record.
static SIGRETURN_STACK: narf_lib::sync::IrqSafeSpinLock<
    Option<BTreeMap<u64, alloc::vec::Vec<SigReturnRecord>>>,
> = narf_lib::sync::IrqSafeSpinLock::new(None);

/// Run `f` against the current task's private sigreturn stack. A user task is
/// never executing on two CPUs concurrently, and delivery/return do not park,
/// so the current trap owns this `UnsafeCell` for the duration of the call.
/// Synthetic syscall tests have no published `UserTaskCtx` and use the legacy
/// table below instead.
fn with_current_sigreturn_stack<R>(
    f: impl FnOnce(&mut alloc::vec::Vec<SigReturnRecord>) -> R,
) -> Option<R> {
    let ctx = crate::user_task::current_user_task()?;
    // SAFETY: `current_user_task` returns the context owned by the task whose
    // trap is executing. The scheduler cannot run that task concurrently, and
    // this closure cannot await or switch context.
    Some(unsafe { f(&mut *(*ctx).sigreturn_stack.get()) })
}

/// Push a fresh record for a signal delivery. `saved_mask` starts `None`; the
/// delivery path fills it via `set_sigreturn_saved_mask` after the frame is built.
fn push_sigreturn_record(
    task: u64,
    use_rsp: bool,
    is_rt: bool,
    interrupted_rsp: u64,
    on_altstack: bool,
) {
    let rec = SigReturnRecord {
        use_rsp,
        is_rt,
        saved_mask: None,
        interrupted_rsp,
        on_altstack,
    };
    if with_current_sigreturn_stack(|stack| {
        prune_abandoned_sigreturn_records(stack, interrupted_rsp);
        stack.push(rec);
    })
    .is_some()
    {
        return;
    }
    let mut g = SIGRETURN_STACK.lock();
    let map = g.get_or_insert_with(BTreeMap::new);
    let stack = map.entry(task).or_default();
    prune_abandoned_sigreturn_records(stack, interrupted_rsp);
    stack.push(rec);
}

/// Drop regular-stack signal frames bypassed by a non-local jump. Signal
/// stacks grow downward, so a later fault at or above the interrupted RSP can
/// no longer return through that frame. Alternate stacks are deliberately not
/// inferred from address ordering: their placement is independent of the
/// regular stack, and retaining a rare abandoned record is safer than pruning
/// an active handler after a user-controlled stack pivot.
fn prune_abandoned_sigreturn_records(
    stack: &mut alloc::vec::Vec<SigReturnRecord>,
    current_rsp: u64,
) {
    while stack
        .last()
        .is_some_and(|rec| !rec.on_altstack && current_rsp >= rec.interrupted_rsp)
    {
        stack.pop();
    }
}

#[cfg(feature = "kernel-test")]
fn smoke_sigreturn_prunes_abandoned_regular_frames() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;

    let rec = |interrupted_rsp, on_altstack| SigReturnRecord {
        use_rsp: true,
        is_rt: true,
        saved_mask: None,
        interrupted_rsp,
        on_altstack,
    };
    // A nested handler is below its outer handler. A non-local jump part-way
    // out must discard only the bypassed inner frame.
    let mut stack = alloc::vec![rec(0x8000, false), rec(0x7000, false)];
    prune_abandoned_sigreturn_records(&mut stack, 0x7800);
    if stack.len() != 1 || stack[0].interrupted_rsp != 0x8000 {
        return TestResult::Fail("sigreturn prune did not discard only the bypassed inner frame");
    }
    // Returning to the outer interrupted depth abandons that frame too.
    prune_abandoned_sigreturn_records(&mut stack, 0x8000);
    if !stack.is_empty() {
        return TestResult::Fail("sigreturn prune retained an abandoned outer frame");
    }
    // Alternate-stack placement is unrelated to the regular stack's address
    // ordering, so it must never be guessed away by this optimization.
    stack.push(rec(0x9000, true));
    prune_abandoned_sigreturn_records(&mut stack, u64::MAX);
    if stack.len() != 1 {
        return TestResult::Fail("sigreturn prune discarded an alternate-stack frame");
    }
    TestResult::Pass
}
#[cfg(feature = "kernel-test")]
narf_kernel_test::kernel_test_in!("userspace", smoke_sigreturn_prunes_abandoned_regular_frames);

/// Record the pre-handler mask on the CURRENT (top) delivery record.
fn set_sigreturn_saved_mask(task: u64, mask: u64) {
    if with_current_sigreturn_stack(|stack| {
        if let Some(rec) = stack.last_mut() {
            rec.saved_mask = Some(mask);
        }
    })
    .is_some()
    {
        return;
    }
    let mut g = SIGRETURN_STACK.lock();
    if let Some(rec) = g
        .as_mut()
        .and_then(|m| m.get_mut(&task))
        .and_then(|v| v.last_mut())
    {
        rec.saved_mask = Some(mask);
    }
}

/// Pop the current handler's record at `sys_sigreturn`. `None` (no record) →
/// the caller falls back to modern defaults (is_rt, !use_rsp, no mask restore).
/// Keep the empty per-task vector so the next signal delivery reuses its
/// allocation; `UserTaskCtx` teardown reclaims it when the task exits. The
/// synthetic-test fallback table likewise retains its empty entry until
/// `release_task_tables` removes that task.
fn pop_sigreturn_record(task: u64) -> Option<SigReturnRecord> {
    if let Some(rec) = with_current_sigreturn_stack(|stack| stack.pop()) {
        return rec;
    }
    let mut g = SIGRETURN_STACK.lock();
    g.as_mut()?.get_mut(&task)?.pop()
}

// Pre-`rt_sigsuspend` signal mask, saved when sigsuspend installs its
// temporary wait mask. POSIX (and Linux's TIF_RESTORE_SIGMASK): the mask
// restored by the interrupting handler's sigreturn must be the mask in
// effect BEFORE sigsuspend replaced it — NOT the temporary suspend mask.
// Without this record, `default_signal_delivery` captured the live (=
// suspend) mask into the sigreturn record's `saved_mask`, so the temporary
// mask survived the handler return and the process ran on it forever.
// Consumed (take) by the first delivery after the suspend; a record left
// by an aborted suspend is dropped by the next explicit sigprocmask
// install (the user retook control of the mask) and swept on task exit.
static SUSPEND_SAVED_MASK: narf_lib::sync::IrqSafeSpinLock<Option<BTreeMap<u64, u64>>> =
    narf_lib::sync::IrqSafeSpinLock::new(None);
/// Records in [`SUSPEND_SAVED_MASK`], changed under its lock. Linux keeps
/// this state per task (`TIF_RESTORE_SIGMASK` + `saved_sigmask`); a single
/// global lock taken by every `rt_sigprocmask` in the system serialised all
/// CPUs on it. A task's own record is published before its own later reads,
/// so a zero count proves it has none without touching the lock.
static SUSPEND_SAVED_MASKS: AtomicUsize = AtomicUsize::new(0);

fn set_suspend_saved_mask(task: u64, mask: u64) {
    let mut g = SUSPEND_SAVED_MASK.lock();
    if g.get_or_insert_with(BTreeMap::new)
        .insert(task, mask)
        .is_none()
    {
        SUSPEND_SAVED_MASKS.fetch_add(1, Ordering::Release);
    }
}

fn take_suspend_saved_mask(task: u64) -> Option<u64> {
    if SUSPEND_SAVED_MASKS.load(Ordering::Acquire) == 0 {
        return None;
    }
    let mut g = SUSPEND_SAVED_MASK.lock();
    let taken = g.as_mut().and_then(|m| m.remove(&task));
    if taken.is_some() {
        SUSPEND_SAVED_MASKS.fetch_sub(1, Ordering::Release);
    }
    taken
}

fn peek_suspend_saved_mask(task: u64) -> Option<u64> {
    if SUSPEND_SAVED_MASKS.load(Ordering::Acquire) == 0 {
        return None;
    }
    SUSPEND_SAVED_MASK
        .lock()
        .as_ref()
        .and_then(|m| m.get(&task).copied())
}

fn clear_suspend_saved_masks() {
    let mut g = SUSPEND_SAVED_MASK.lock();
    *g = Some(BTreeMap::new());
    SUSPEND_SAVED_MASKS.store(0, Ordering::Release);
}

/// PTRACE_GETSIGMASK: the mask of `task`, or for a thread in sigsuspend, ppoll
/// and the like the one that it goes back to (`saved_sigmask`).
pub(crate) fn ptrace_sigmask(task: u64) -> u64 {
    peek_suspend_saved_mask(task).unwrap_or_else(|| signal_mask_of(task))
}

/// PTRACE_SETSIGMASK: `task`'s mask is `mask` without SIGKILL and SIGSTOP, and
/// it goes back to no other one (`clear_tsk_restore_sigmask`).
pub(crate) fn ptrace_set_sigmask(task: u64, mask: u64) {
    let _ = take_suspend_saved_mask(task);
    set_signal_mask_for_task(task, mask);
}

/// Mask to place in the current thread's user signal frame. A suspended wait
/// restores its original mask, rather than the temporary wait mask. Peek here:
/// only a successfully installed frame consumes the suspend record.
pub fn signal_mask_for_delivery() -> u64 {
    let task = current_task_id();
    peek_suspend_saved_mask(task).unwrap_or_else(|| signal_mask_of(task))
}

#[cfg(feature = "kernel-test")]
fn smoke_delivery_mask_preserves_suspend_record() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    let task = current_task_id();
    let old = signal_mask_of(task);
    let prior_suspend = take_suspend_saved_mask(task);
    set_signal_mask_for_task(task, sig_bit(15));
    set_suspend_saved_mask(task, sig_bit(12));
    let selected = signal_mask_for_delivery();
    let retained = take_suspend_saved_mask(task);
    let ordinary = signal_mask_for_delivery();
    set_signal_mask_for_task(task, old);
    if let Some(prior) = prior_suspend {
        set_suspend_saved_mask(task, prior);
    }
    if selected != sig_bit(12) || retained != Some(sig_bit(12)) || ordinary != sig_bit(15) {
        return TestResult::Fail("frame mask did not preserve the original suspended-wait mask");
    }
    TestResult::Pass
}
#[cfg(feature = "kernel-test")]
narf_kernel_test::kernel_test_in!(
    "userspace/signals",
    smoke_delivery_mask_preserves_suspend_record
);

/// Install a syscall-scoped temporary signal mask while preserving the mask
/// from the syscall's first entry across RIP-rewind park/re-executions.
///
/// pselect6/ppoll/epoll_pwait share Linux's TIF_RESTORE_SIGMASK model with
/// rt_sigsuspend: normal completion restores the saved mask directly, while
/// an interrupting signal delivery consumes the saved value and arranges for
/// sigreturn to restore it after the handler.
pub(crate) fn install_temporary_signal_mask(task: u64, mask: u64) {
    let already_installed = peek_suspend_saved_mask(task).is_some();
    if already_installed {
        let _ = set_signal_mask_for_task(task, mask);
        return;
    }
    let prior = set_signal_mask_for_task(task, mask);
    set_suspend_saved_mask(task, prior);
}

/// Restore a syscall-scoped temporary signal mask on a non-signal return.
/// If signal delivery already consumed the saved value, sigreturn owns the
/// restoration and this is intentionally a no-op.
pub(crate) fn restore_temporary_signal_mask(task: u64) {
    if let Some(prior) = take_suspend_saved_mask(task) {
        let _ = set_signal_mask_for_task(task, prior);
    }
}

/// Initialise the per-task pending+mask+altstack registries.
/// Pair with `sigaction_init` at boot.
pub fn signal_init() {
    pending_signal_bits_clear();
    signal_bits_clear(&SIGNAL_READABLE_GEN);
    signal_bits_clear(&SIGNAL_RAISE_GEN);
    signal_bits_clear(&SIGNAL_MASK);
    *SIG_ALTSTACK.lock() = Some(BTreeMap::new());
    // Pending bits and queued siginfo payloads are one logical signal state.
    // Reinitialising only the bitmaps leaves an unreachable payload behind;
    // the next signal of the same number can then consume stale si_code/value
    // even though the failed/current send never published anything. This is
    // also what made ABI transactionality tests misattribute a payload queued
    // by an earlier fixture to a later EFAULT/EINVAL call.
    sigqueue_clear();
}

/// Reset the registries — test hook. Drops every per-task entry.
#[doc(hidden)]
pub fn __test_signal_reset() {
    pending_signal_bits_clear();
    signal_bits_clear(&SIGNAL_READABLE_GEN);
    signal_bits_clear(&SIGNAL_RAISE_GEN);
    signal_bits_clear(&SIGNAL_MASK);
    *SIG_ALTSTACK.lock() = Some(BTreeMap::new());
    sigqueue_clear();
    clear_suspend_saved_masks();
}

// ── Thread-group shared pending (Linux `signal->shared_pending`) ─────
//
// Linux keeps two pending sets per task: the thread's private
// `task->pending` (tkill/tgkill/rt_tgsigqueueinfo, synchronous faults,
// SIGPIPE, ptrace) and the thread group's `signal->shared_pending`
// (kill(pid), sigqueue(pid), pidfd, a child's SIGCHLD, SIGIO/timers aimed at
// a process, tty job-control signals to a process group). `dequeue_signal`
// drains the private set first, then the shared one; `sigpending()` reports
// their union; any thread that does not block a shared signal may take it
// (`complete_signal`).
//
// The shared set lives in the SAME tables as the private ones
// (SIGNAL_PENDING, SIGQUEUE_INFO, SIGNAL_READABLE_GEN, SIGNAL_RAISE_GEN)
// under a key no task id can take: SHARED_PENDING_KEY_BIT | the group
// leader's task id. Every per-key primitive therefore works on either set,
// and a consumer only has to decide WHICH key it is operating on.

/// Tag bit marking a thread group's shared-pending key (task ids are far
/// below 2^62).
const SHARED_PENDING_KEY_BIT: u64 = 1 << 62;

/// Key of the shared pending set of `task`'s thread group.
#[inline]
pub(crate) fn shared_pending_key(task: u64) -> u64 {
    SHARED_PENDING_KEY_BIT | process_state_key(task)
}

/// The process whose shared pending set `key` names, by its leader's task
/// ([`process_state_key`]); `None` for a thread's private set.
#[inline]
pub(crate) fn shared_pending_owner(key: u64) -> Option<u64> {
    (key & SHARED_PENDING_KEY_BIT != 0).then_some(key & !SHARED_PENDING_KEY_BIT)
}

/// The thread's private pending set (`task->pending`).
#[inline]
pub(crate) fn signal_pending_private(task: u64) -> u64 {
    signal_bits_get(&SIGNAL_PENDING, task)
}

/// Its thread group's shared pending set (`signal->shared_pending`).
#[inline]
pub(crate) fn signal_pending_shared(task: u64) -> u64 {
    if SIGNAL_PENDING_TASKS.load(Ordering::Acquire) == 0 {
        return 0;
    }
    signal_bits_get(&SIGNAL_PENDING, shared_pending_key(task))
}

/// Every signal pending for `task`: its private set plus its group's
/// shared set — what `sigpending()`, sigwait and signalfd observe on Linux.
pub fn signal_pending_of(task: u64) -> u64 {
    signal_pending_private(task) | signal_pending_shared(task)
}

/// Signals that can interrupt this thread's syscall. A shared signal wakes
/// one selected thread; other runnable siblings must not observe it as their
/// own handler work on every syscall exit. Explicit sigwait/signalfd consumers
/// use signal_pending_of instead. Forced stop/kill remain eligible everywhere.
fn signal_pending_for_delivery(task: u64) -> u64 {
    let private = signal_pending_private(task);
    let shared = signal_pending_shared(task);
    if shared == 0 {
        return private;
    }
    let notified = crate::user_task::with_user_task_ctx(task, |ctx| {
        ctx.signal_delivery_notified.load(Ordering::Acquire)
    })
    .unwrap_or(true);
    private
        | if notified {
            shared
        } else {
            shared & UNBLOCKABLE_MASK
        }
}

#[cfg(feature = "kernel-test")]
fn smoke_shared_signal_selected_thread_and_consumers() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    const LEADER: u64 = 0x5A77_0000;
    const SIBLING: u64 = LEADER + 1;
    const PID: u64 = LEADER + 2;
    let leader = crate::task::Task::new_registered(LEADER, PID);
    let sibling = crate::task::Task::new_registered(SIBLING, PID);
    register_pid_task_mapping(PID, LEADER);
    register_task_to_pid(SIBLING, PID);
    struct Cleanup;
    impl Drop for Cleanup {
        fn drop(&mut self) {
            release_shared_pending(LEADER);
            for tid in [SIBLING, LEADER] {
                release_task_tables(tid);
                crate::task::release_task(tid);
                let _identity = PID_TASK_MUTATION.lock();
                if let Some(map) = TASK_TO_PID[pid_task_shard(tid)].map.lock().as_mut() {
                    map.remove(&tid);
                }
                tgid_member_remove(tid, PID);
            }
            let _identity = PID_TASK_MUTATION.lock();
            if let Some(map) = PID_TO_TASK[pid_task_shard(PID)].map.lock().as_mut() {
                map.remove(&PID);
            }
        }
    }
    let _cleanup = Cleanup;
    // These synthetic tasks bypass boot's signal_init and clone inheritance.
    // Seed each private bucket explicitly: a focused suite may never have
    // initialised the sibling's shard before raise_signal_pending uses it.
    for tid in [LEADER, SIBLING] {
        pending_signal_bits_update_or_init(tid, |_| {});
    }
    let alarm = sig_bit(14);
    let _ = raise_group_signal(LEADER, 14, GroupSigInfo::Kernel);
    if signal_pending_of(SIBLING) & alarm == 0 {
        return TestResult::Fail("shared pending must remain visible to the sibling");
    }
    if !has_interrupting_signal(LEADER) || has_interrupting_signal(SIBLING) {
        return TestResult::Fail("only the selected thread may take the shared handler");
    }
    // Explicit consumers are allowed to dequeue the shared signal even when
    // another thread was selected for handler delivery.
    if !sigwait_should_wake(SIBLING, alarm) || sigwait_take(SIBLING, alarm).is_none() {
        return TestResult::Fail("selection hid shared pending from sigwait");
    }
    if signal_pending_of(LEADER) & alarm != 0 {
        return TestResult::Fail("sigwait did not consume the process-wide instance");
    }
    leader
        .uctx
        .signal_delivery_notified
        .store(false, Ordering::Release);
    sibling
        .uctx
        .signal_delivery_notified
        .store(false, Ordering::Release);
    ensure_signal_pending_slot(LEADER);
    if !raise_group_signal_irq(LEADER, 14)
        || !has_interrupting_signal(LEADER)
        || has_interrupting_signal(SIBLING)
    {
        return TestResult::Fail("IRQ timer raise did not preserve thread selection");
    }
    // Blocking the selected signal retargets the pending instance; unblocking
    // it makes the original thread eligible again, as recalc_sigpending does.
    set_signal_mask_for_task(LEADER, alarm);
    if has_interrupting_signal(LEADER) || !has_interrupting_signal(SIBLING) {
        return TestResult::Fail("mask change did not retarget the shared signal");
    }
    leader
        .uctx
        .signal_delivery_notified
        .store(false, Ordering::Release);
    set_signal_mask_for_task(LEADER, 0);
    if !has_interrupting_signal(LEADER) {
        return TestResult::Fail("unblocking pending shared work did not notify the thread");
    }
    flush_group_pending_signal(LEADER, 14);
    sibling
        .uctx
        .signal_delivery_notified
        .store(false, Ordering::Release);
    // Thread-directed pending is independent of the shared notification gate.
    raise_signal_pending(SIBLING, 10);
    sibling
        .uctx
        .signal_delivery_notified
        .store(false, Ordering::Release);
    if !has_interrupting_signal(SIBLING) {
        return TestResult::Fail("private pending was suppressed by shared selection");
    }
    clear_signal_pending(SIBLING, 10);
    let _ = raise_group_signal(LEADER, 19, GroupSigInfo::Kernel);
    sibling
        .uctx
        .signal_delivery_notified
        .store(false, Ordering::Release);
    if !is_signal_pending(SIBLING) {
        return TestResult::Fail("unnotified sibling suppressed an uncatchable stop");
    }
    TestResult::Pass
}
#[cfg(feature = "kernel-test")]
narf_kernel_test::kernel_test_in!(
    "userspace/signals",
    smoke_shared_signal_selected_thread_and_consumers
);

/// The return-to-user gate (Linux `TIF_SIGPENDING`) is set by every writer
/// that can make work actionable for a thread and stays clear otherwise:
/// a private raise (even of a blocked signal), an unblocking mask change, a
/// shared signal's thread selection, an unblockable group signal for every
/// thread, a job-control stop. A blocking mask change and an ordinary shared
/// signal another thread was selected for leave it clear, so a standing
/// blocked signal costs nothing at syscall exit.
#[cfg(feature = "kernel-test")]
fn smoke_signal_return_gate_follows_writers() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    const LEADER: u64 = 0x5A79_0000;
    const SIBLING: u64 = LEADER + 1;
    const PID: u64 = LEADER + 2;
    let leader = crate::task::Task::new_registered(LEADER, PID);
    let sibling = crate::task::Task::new_registered(SIBLING, PID);
    register_pid_task_mapping(PID, LEADER);
    register_task_to_pid(SIBLING, PID);
    struct Cleanup;
    impl Drop for Cleanup {
        fn drop(&mut self) {
            release_shared_pending(LEADER);
            for tid in [SIBLING, LEADER] {
                release_task_tables(tid);
                crate::task::release_task(tid);
                let _identity = PID_TASK_MUTATION.lock();
                if let Some(map) = TASK_TO_PID[pid_task_shard(tid)].map.lock().as_mut() {
                    map.remove(&tid);
                }
                tgid_member_remove(tid, PID);
            }
            let _identity = PID_TASK_MUTATION.lock();
            if let Some(map) = PID_TO_TASK[pid_task_shard(PID)].map.lock().as_mut() {
                map.remove(&PID);
            }
        }
    }
    let _cleanup = Cleanup;
    for tid in [LEADER, SIBLING] {
        pending_signal_bits_update_or_init(tid, |_| {});
    }
    let quiet = |tid: u64| {
        __test_signal_hint_clear(tid);
        let _ = crate::task::with_task_ref(tid, |t| {
            t.uctx
                .signal_delivery_notified
                .store(false, Ordering::Release)
        });
    };
    let needs = |tid: u64| __test_signal_return_needs_work(tid) == Some(true);
    if __test_signal_hint(LEADER) != Some(true) {
        return TestResult::Fail("a new thread must check on its first return");
    }
    quiet(LEADER);
    quiet(SIBLING);
    if needs(LEADER) || needs(SIBLING) {
        return TestResult::Fail("a quiet thread's return gate was open");
    }
    // Blocking changes nothing a return must act on.
    set_signal_mask_for_task(LEADER, sig_bit(10));
    if needs(LEADER) {
        return TestResult::Fail("a blocking mask change opened the gate");
    }
    // A private raise opens it, blocked or not (the return recalculates).
    raise_signal_pending(LEADER, 10);
    if !needs(LEADER) || needs(SIBLING) {
        return TestResult::Fail("a private raise did not open exactly its thread's gate");
    }
    quiet(LEADER);
    // Unblocking the pending signal opens it again.
    set_signal_mask_for_task(LEADER, 0);
    if !needs(LEADER) {
        return TestResult::Fail("unblocking a pending signal left the gate closed");
    }
    clear_signal_pending(LEADER, 10);
    quiet(LEADER);
    // An ordinary shared signal opens only the selected thread's gate.
    let _ = raise_group_signal(LEADER, 14, GroupSigInfo::Kernel);
    if !needs(LEADER) || needs(SIBLING) {
        return TestResult::Fail("a shared signal did not open only the selected thread");
    }
    flush_group_pending_signal(LEADER, 14);
    quiet(LEADER);
    quiet(SIBLING);
    // An unblockable shared signal is takeable by any thread: all open.
    let _ = raise_group_signal(LEADER, 19, GroupSigInfo::Kernel);
    if !needs(LEADER) || !needs(SIBLING) {
        return TestResult::Fail("an unblockable group signal skipped a thread");
    }
    clear_pending_signal_bits(shared_pending_key(LEADER), sig_bit(19));
    quiet(LEADER);
    quiet(SIBLING);
    // A stop that another thread started is taken at the next exit to user
    // mode.
    crate::jobctl::__test_reset(LEADER);
    let _ = raise_group_signal(LEADER, 19, GroupSigInfo::Kernel);
    flush_group_pending_signal(LEADER, 19);
    quiet(LEADER);
    quiet(SIBLING);
    crate::jobctl::__test_update(LEADER, 0, crate::jobctl::STOP_DEQUEUED);
    let turn = crate::jobctl::stop(LEADER, 19);
    let stopped = needs(SIBLING);
    crate::jobctl::__test_reset(LEADER);
    crate::jobctl::__test_reset(SIBLING);
    if turn != (crate::jobctl::Turn::Sleep { last: false }) {
        return TestResult::Fail("a stop signal did not stop the thread that took it");
    }
    if !stopped {
        return TestResult::Fail("a job-control stop left the gate closed");
    }
    drop(leader);
    drop(sibling);
    TestResult::Pass
}
#[cfg(feature = "kernel-test")]
narf_kernel_test::kernel_test_in!(
    "userspace/signals",
    smoke_signal_return_gate_follows_writers
);

/// A shell's child-reaping loop: block SIGCHLD, fork, and `sigsuspend` with
/// it unblocked. When the child exits before the parent reaches `sigsuspend`,
/// the group-shared SIGCHLD is pending while blocked, so the raise notified
/// no thread. `sigsuspend`'s mask install must recompute that claim
/// (`set_current_blocked` → `recalc_sigpending`); a raw mask store left the
/// signal undeliverable to this thread, so the wait returned -EINTR with no
/// handler run (or slept through it) and zsh/dash never reaped the child.
#[cfg(feature = "kernel-test")]
fn smoke_sigsuspend_unblocks_shared_pending_signal() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    const LEADER: u64 = 0x5A78_0000;
    const PID: u64 = LEADER + 2;
    // The shell installs a SIGCHLD handler; with no handler SIGCHLD is ignored
    // (and never interrupts), so this fixture stands SIGUSR1 in for it: same
    // group-shared raise, a default action that is not Ignore.
    const SIGCHLD: u32 = 10;
    struct Ctx {
        args: SyscallArgs,
        ret: Option<SyscallReturn>,
    }
    impl TrapContext for Ctx {
        fn args(&self) -> &SyscallArgs {
            &self.args
        }
        fn set_return(&mut self, r: SyscallReturn) {
            self.ret = Some(r);
        }
        fn user_rsp(&self) -> u64 {
            0
        }
        fn rip(&self) -> u64 {
            0
        }
        fn set_rip(&mut self, _rip: u64) {}
        fn redirect_to_kernel(&mut self, _rip: u64, _rsp: u64) -> bool {
            false
        }
    }
    fn lookup() -> u64 {
        LEADER
    }
    let _kbuf = kernel_buffers_guard();
    let leader = crate::task::Task::new_registered(LEADER, PID);
    register_pid_task_mapping(PID, LEADER);
    install_task_id_lookup(lookup);
    struct Cleanup;
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = take_suspend_saved_mask(LEADER);
            release_shared_pending(LEADER);
            release_task_tables(LEADER);
            crate::task::release_task(LEADER);
            let _identity = PID_TASK_MUTATION.lock();
            if let Some(map) = TASK_TO_PID[pid_task_shard(LEADER)].map.lock().as_mut() {
                map.remove(&LEADER);
            }
            tgid_member_remove(LEADER, PID);
            if let Some(map) = PID_TO_TASK[pid_task_shard(PID)].map.lock().as_mut() {
                map.remove(&PID);
            }
            __test_reset_task_id_lookup();
        }
    }
    let _cleanup = Cleanup;
    pending_signal_bits_update_or_init(LEADER, |_| {});
    // `child_block()`: SIGCHLD blocked while the child runs and exits.
    set_signal_mask_for_task(LEADER, sig_bit(SIGCHLD));
    leader
        .uctx
        .signal_delivery_notified
        .store(false, Ordering::Release);
    let _ = raise_group_signal(LEADER, SIGCHLD, GroupSigInfo::Kernel);
    if has_interrupting_signal(LEADER) {
        return TestResult::Fail("a blocked shared SIGCHLD must not interrupt");
    }
    // `sigsuspend(&empty)`.
    let empty: u64 = 0;
    let mut ctx = Ctx {
        args: SyscallArgs {
            arg0: &empty as *const u64 as u64,
            arg1: 8,
            ..SyscallArgs::default()
        },
        ret: None,
    };
    // No handler frame can be built on this synthetic context: run the
    // suspend with delivery unhooked (the kernel-test pause fallback).
    let saved_hook = SIGNAL_DELIVERY_HOOK.swap(0, Ordering::AcqRel);
    handler_sys_rt_sigsuspend::sys_rt_sigsuspend(&mut ctx);
    SIGNAL_DELIVERY_HOOK.store(saved_hook, Ordering::Release);
    if signal_mask_of(LEADER) & sig_bit(SIGCHLD) != 0 {
        return TestResult::Fail("sigsuspend did not install its mask");
    }
    if !has_interrupting_signal(LEADER) {
        return TestResult::Fail(
            "sigsuspend unblocked a pending shared SIGCHLD but the thread cannot take it",
        );
    }
    if take_suspend_saved_mask(LEADER) != Some(sig_bit(SIGCHLD)) {
        return TestResult::Fail("sigsuspend did not save the pre-suspend mask");
    }
    TestResult::Pass
}
#[cfg(feature = "kernel-test")]
narf_kernel_test::kernel_test_in!(
    "userspace/signals/suspend",
    smoke_sigsuspend_unblocks_shared_pending_signal
);

/// Consume one instance of the lowest pending signal in `set` for a
/// `rt_sigtimedwait` caller: the private set first, then the group's shared
/// set (`dequeue_signal`).
pub(crate) fn sigwait_take(task: u64, set: u64) -> Option<SigwaitTaken> {
    sigwait_take_locked(task, set).or_else(|| sigwait_take_locked(shared_pending_key(task), set))
}

/// The task a signalfd operation acts for. Linux `signalfd_poll`/`read` use
/// `current`: the thread reading or polling dequeues its OWN private set plus
/// its group's shared set, whichever thread created the fd. A caller outside
/// the creator's thread group (an inherited fd across fork) keeps reading as
/// the creator, the historical NARF binding.
pub(crate) fn signalfd_reader(owner: u64) -> u64 {
    let current = current_task_id();
    if current != 0 && process_state_key(current) == process_state_key(owner) {
        current
    } else {
        owner
    }
}

/// Drop `task`'s thread group's shared pending set: bits, queued payloads and
/// readiness generations. Called when the whole group has exited.
pub(crate) fn release_shared_pending(task: u64) {
    let key = shared_pending_key(task);
    pending_signal_bits_remove(key);
    signal_bits_remove(&SIGNAL_READABLE_GEN, key);
    signal_bits_remove(&SIGNAL_RAISE_GEN, key);
    let bucket = &SIGQUEUE_INFO[sigqueue_bucket(key)];
    let mut values = bucket.values.lock();
    if let Some(m) = values.as_mut() {
        m.retain(|&(k, _), _| k != key);
    }
    let mut bare = alloc::vec::Vec::new();
    bucket.bare.lock().retain(|&(k, _), charge| match k == key {
        true => {
            bare.push(charge.take());
            false
        }
        false => true,
    });
    drop(values);
    drop(bare);
}

/// Discard every pending instance of `signum` for `task`'s whole thread
/// group — its shared set and each thread's private set. Linux
/// `do_sigaction` does this when the new disposition ignores the signal
/// (POSIX: "the pending signal shall be discarded, whether or not it is
/// blocked").
pub(crate) fn flush_group_pending_signal(task: u64, signum: u32) {
    let key = shared_pending_key(task);
    purge_sigqueue(key, signum);
    let pid = task_to_pid_raw(task).unwrap_or(task);
    let mut members = thread_group_members(pid);
    if !members.contains(&task) {
        members.push(task);
    }
    for t in members {
        purge_sigqueue(t, signum);
    }
}

/// The tail of `do_sigaction`. A disposition that now ignores `signum`
/// discards every pending instance of it, in the shared set and in every
/// thread. One that no longer does raises it again for the POSIX timers that
/// expired meanwhile.
pub(crate) fn note_disposition_change(task: u64, signum: u32, old: SigAction, new: SigAction) {
    let ignores = |action: SigAction| match action.handler {
        0 => matches!(
            default_signal_action(signum),
            DefaultAction::Ignore | DefaultAction::Continue
        ),
        handler => handler == 1,
    };
    if ignores(new) {
        flush_group_pending_signal(task, signum);
    } else if ignores(old) {
        crate::posix_timer::signal_unignored(task, signum);
    }
}

/// `__set_task_blocked` -> `retarget_shared_pending`: signals newly blocked by
/// `task` that are pending in its group's shared set are handed to a thread
/// that can still take them.
#[inline]
pub(crate) fn note_mask_change(task: u64, old: u64, new: u64) {
    if old & !new != 0 {
        // `recalc_sigpending` after `__set_current_blocked`: a pending
        // private signal may now be deliverable.
        signal_hint_task(task);
    }
    // The shared-set lookups are only needed when bits actually changed;
    // an unchanged mask (the common `sigprocmask(SIG_SETMASK, &same)` of
    // libc's signal-blocking wrappers) touches no other table.
    if old & !new != 0 && old & !new & signal_pending_shared(task) != 0 {
        crate::user_task::with_user_task_ctx(task, |ctx| {
            ctx.signal_delivery_notified.store(true, Ordering::Release);
        });
    }
    let newly_blocked = new & !old;
    if newly_blocked != 0 && signal_pending_shared(task) & newly_blocked != 0 {
        retarget_shared_pending(task, newly_blocked);
    }
}

/// `next_signal` over the two sets: the lowest deliverable signal in the
/// private set if any, else the lowest in the shared set. `allowed` is the
/// set the caller may take (e.g. `!blocked`). Returns `(signum, source key)`.
pub(crate) fn next_deliverable(task: u64, allowed: u64) -> Option<(u32, u64)> {
    let private = signal_pending_private(task) & allowed;
    if private != 0 {
        return Some((sig_from_bit(private), task));
    }
    let shared = signal_pending_shared(task) & allowed;
    (shared != 0).then(|| (sig_from_bit(shared), shared_pending_key(task)))
}

/// Linux `fatal_signal_pending()` for the CURRENT task: an uncatchable
/// SIGKILL is queued. The page-fault path uses this to stop servicing
/// demand faults for a task that is already condemned — after the OOM
/// killer queues SIGKILL and reaps the victim's anonymous frames, the
/// victim's next touch faults; servicing that fault hands it a fresh
/// zero page and lets it keep executing on wiped state until it dies of
/// a #GP (stress-ng then reports "unexpected SIGSEGV" instead of the
/// OOM kill). Dying AT the fault is Linux's `VM_FAULT_SIGKILL` shape.
pub fn current_task_fatal_signal_pending() -> bool {
    task_fatal_signal_pending(current_task_id())
}

/// The signals that the current task leaves for its `rt_sigtimedwait`.
fn sigwait_reserved() -> u64 {
    crate::user_task::current_user_task()
        .map(|u| {
            // SAFETY: in-flight task's poller-pinned UserTaskCtx; atomic load only.
            unsafe {
                (*u).sigwait_set.load(Ordering::Acquire)
                    | (*u).sigwait_reserve.load(Ordering::Acquire)
            }
        })
        .unwrap_or(0)
}

/// Whether a signal waits that the current task would take on its way to user
/// mode (Linux `signal_pending`, without the ignored ones).
pub fn current_task_signal_pending() -> bool {
    has_interrupting_signal_except(current_task_id(), sigwait_reserved())
}

/// Whether the current task's whole process is exiting. One thread that leaves a
/// process alone does not count: others may join it.
pub fn current_process_exiting() -> bool {
    crate::task::with_task_ref(current_task_id(), |t| {
        t.group_exiting.load(Ordering::Acquire) || t.group_exec.is_exiting()
    })
    .unwrap_or(false)
}

/// [`current_task_fatal_signal_pending`] for an explicit task. The pending
/// mask keeps signal N at bit N-1 (`sig_bit`), so SIGKILL is bit 8; testing
/// bit 9 asked about SIGUSR1 instead — every task with a SIGUSR1 queued looked
/// condemned (a page fault ran signal delivery before servicing the fault,
/// and a ptrace PTRACE_EVENT_EXIT stop was skipped), while a task the OOM
/// killer had actually SIGKILLed kept faulting in fresh pages.
pub(crate) fn task_fatal_signal_pending(task: u64) -> bool {
    signal_pending_of(task) & sig_bit(9) != 0
}

#[cfg(feature = "kernel-test")]
fn smoke_fatal_signal_pending_is_sigkill() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    const TASK: u64 = 0x5f_a7a1;
    // The registries are only live once `signal_init` ran; in the kernel-test
    // image this case can run before any ABI fixture installed them, and an
    // uninstalled table drops every raise.
    __test_signal_reset();
    raise_signal_pending(TASK, 10); // SIGUSR1
    if signal_pending_of(TASK) & sig_bit(10) == 0 {
        __test_signal_reset();
        return TestResult::Fail("the SIGUSR1 raise did not land");
    }
    if task_fatal_signal_pending(TASK) {
        __test_signal_reset();
        return TestResult::Fail("a pending SIGUSR1 read as a fatal signal");
    }
    raise_signal_pending(TASK, 9); // SIGKILL
    let fatal = task_fatal_signal_pending(TASK);
    __test_signal_reset();
    if !fatal {
        return TestResult::Fail("a pending SIGKILL did not read as fatal");
    }
    TestResult::Pass
}
#[cfg(feature = "kernel-test")]
narf_kernel_test::kernel_test_in!("userspace", smoke_fatal_signal_pending_is_sigkill);

/// What a killed task is making is killed with it, a process or a thread, and
/// what any other task makes is not, whatever else is pending for it.
#[cfg(feature = "kernel-test")]
fn smoke_fork_of_a_killed_task_is_killed() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    const PARENT: u64 = 0x5f_a7a2;
    const CHILD: u64 = 0x5f_a7a3;
    let mut result = TestResult::Pass;
    for thread in [false, true] {
        __test_signal_reset();
        raise_signal_pending(PARENT, 10); // SIGUSR1
        end_fork_of_killed(PARENT, CHILD, thread);
        if signal_pending_of(CHILD) != 0 {
            result = TestResult::Fail("the child of a live task was killed");
        }
        raise_signal_pending(PARENT, 9); // SIGKILL
        end_fork_of_killed(PARENT, CHILD, thread);
        if !task_fatal_signal_pending(CHILD) {
            result = TestResult::Fail("the child of a killed task lives on");
        }
    }
    __test_signal_reset();
    result
}
#[cfg(feature = "kernel-test")]
narf_kernel_test::kernel_test_in!("userspace", smoke_fork_of_a_killed_task_is_killed);

/// Test hook for the exact empty/non-empty task count that gates syscall-return
/// signal delivery.
#[doc(hidden)]
pub fn __test_pending_signal_task_count() -> usize {
    SIGNAL_PENDING_TASKS.load(Ordering::Acquire)
}

pub fn signal_readable_generation(task: u64) -> u64 {
    // A raise to either set advances what this task can read.
    signal_bits_get(&SIGNAL_READABLE_GEN, task).wrapping_add(signal_bits_get(
        &SIGNAL_READABLE_GEN,
        shared_pending_key(task),
    ))
}

/// Per-task raise generation — bumped on every signal raise. See
/// [`SIGNAL_RAISE_GEN`]. Read by the poll/epoll park's signalfd lost-wake guard.
pub fn signal_raise_generation(task: u64) -> u64 {
    signal_bits_get(&SIGNAL_RAISE_GEN, task)
        .wrapping_add(signal_bits_get(&SIGNAL_RAISE_GEN, shared_pending_key(task)))
}

/// POSIX default action for a signal when no handler is installed.
/// Mirrors the table in `signal(7)`. Used by the kernel to decide
/// what to do when a signal is pending + deliverable but the task
/// has no sigaction registered: terminate it, terminate + dump,
/// stop it, continue it, or ignore it.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum DefaultAction {
    /// Default action is "terminate the process" (POSIX `Term`).
    Terminate,
    /// Default action is "terminate + core dump" (POSIX `Core`).
    CoreDump,
    /// Default action is "stop the process" (POSIX `Stop`).
    Stop,
    /// Default action is "continue the process if stopped" (POSIX `Cont`).
    Continue,
    /// Default action is "ignore the signal" (POSIX `Ign`).
    Ignore,
}

/// Look up the POSIX-default action for `signum`. Reference table:
/// `signal(7)`, Linux's `kernel/signal.c::sig_kernel_*` family.
/// Signals not assigned in the standard table fall through to
/// `Terminate` — Linux uses the same fallback.
pub fn default_signal_action(signum: u32) -> DefaultAction {
    match signum {
        1 => DefaultAction::Terminate,  // SIGHUP
        2 => DefaultAction::Terminate,  // SIGINT
        3 => DefaultAction::CoreDump,   // SIGQUIT
        4 => DefaultAction::CoreDump,   // SIGILL
        5 => DefaultAction::CoreDump,   // SIGTRAP
        6 => DefaultAction::CoreDump,   // SIGABRT / SIGIOT
        7 => DefaultAction::CoreDump,   // SIGBUS
        8 => DefaultAction::CoreDump,   // SIGFPE
        9 => DefaultAction::Terminate,  // SIGKILL (cannot be caught)
        10 => DefaultAction::Terminate, // SIGUSR1
        11 => DefaultAction::CoreDump,  // SIGSEGV
        12 => DefaultAction::Terminate, // SIGUSR2
        13 => DefaultAction::Terminate, // SIGPIPE
        14 => DefaultAction::Terminate, // SIGALRM
        15 => DefaultAction::Terminate, // SIGTERM
        16 => DefaultAction::Terminate, // SIGSTKFLT (Linux-specific)
        17 => DefaultAction::Ignore,    // SIGCHLD
        18 => DefaultAction::Continue,  // SIGCONT
        19 => DefaultAction::Stop,      // SIGSTOP (cannot be caught)
        20 => DefaultAction::Stop,      // SIGTSTP
        21 => DefaultAction::Stop,      // SIGTTIN
        22 => DefaultAction::Stop,      // SIGTTOU
        23 => DefaultAction::Ignore,    // SIGURG
        24 => DefaultAction::CoreDump,  // SIGXCPU
        25 => DefaultAction::CoreDump,  // SIGXFSZ
        26 => DefaultAction::Terminate, // SIGVTALRM
        27 => DefaultAction::Terminate, // SIGPROF
        28 => DefaultAction::Ignore,    // SIGWINCH
        29 => DefaultAction::Terminate, // SIGIO / SIGPOLL
        30 => DefaultAction::Terminate, // SIGPWR
        31 => DefaultAction::CoreDump,  // SIGSYS
        _ => DefaultAction::Terminate,
    }
}

// ── /proc/[pid] identity and image snapshots ──────────────────
//
// Both are populated at task-creation time (boot init, sys_execve)
// and queried by the proc_task_info hook below. The comm name is
// also writable through prctl(PR_SET_NAME).

// /proc/[pid]/exe target: the absolute path of the last successfully
// exec'd image (for a `#!` script, the interpreter — Linux points the
// exe link at whatever binary is actually mapped). Recorded by
// sys_execve next to the argv/comm publish; fork and clone retain the
// parent's immutable snapshot until the child replaces it.

/// File-backed image ranges published by a successful exec. The address-space
/// region table owns permissions and lifetime; this immutable snapshot preserves
/// the loader's file identity and page offset for `/proc/<pid>/maps`.
///
/// `AddressSpace` deliberately does not retain VFS paths, so keeping this
/// exec-scoped metadata here avoids making the generic VM depend on VFS names.
/// Dynamic mappings created by a later mmap still have unknown backing until
/// that syscall gains equivalent provenance.
use crate::proc_identity::ImageMapping as ProcImageMapping;

fn proc_image_mappings_snapshot(task: u64) -> Option<Arc<alloc::vec::Vec<ProcImageMapping>>> {
    crate::proc_identity::read(task, |state| state.mappings.clone()).flatten()
}

fn proc_absolute_path(task: u64, path: &str) -> alloc::string::String {
    if path.starts_with('/') || path.starts_with(HOST_ANCHORED) {
        alloc::string::String::from(path)
    } else {
        let mut absolute = cwd_of(task);
        if !absolute.ends_with('/') {
            absolute.push('/');
        }
        absolute.push_str(path);
        absolute
    }
}

fn set_proc_image_mappings(
    task: u64,
    mappings: &[crate::process::LoadedMapping],
    main_program_path: &str,
) {
    // Linux task_statm uses the main ELF's start_code/end_code, not the
    // sum of every executable VMA (libraries, JIT and executable stacks).
    let text_pages = proc_image_text_pages(mappings);
    let main_program_path = proc_absolute_path(task, main_program_path);
    let mut image_mappings = alloc::vec::Vec::new();
    if image_mappings.try_reserve(mappings.len()).is_err() {
        // `/proc/maps` provenance is diagnostic metadata. A failure to retain
        // it must not turn an otherwise successful exec into a kernel panic.
        drop(crate::proc_identity::update(task, |state| {
            state.text_pages = text_pages;
            state.mappings.take()
        }));
        return;
    }
    for mapping in mappings {
        if mapping.len == 0 {
            continue;
        }
        let Some(end) = mapping.addr.checked_add(mapping.len) else {
            continue;
        };
        image_mappings.push(ProcImageMapping {
            start: mapping.addr,
            end,
            file_offset: mapping.pgoff,
            device: mapping.device,
            inode: mapping.inode,
            pathname: mapping
                .filename
                .as_ref()
                .cloned()
                .unwrap_or_else(|| main_program_path.clone()),
        });
    }
    // Retain one immutable snapshot. Fork/clone only clone this reference.
    let snapshot = Arc::try_new(image_mappings).ok();
    drop(crate::proc_identity::update(task, |state| {
        state.text_pages = text_pages;
        core::mem::replace(&mut state.mappings, snapshot)
    }));
}

fn proc_image_text_pages(mappings: &[crate::process::LoadedMapping]) -> u64 {
    let mut start = u64::MAX;
    let mut end = 0;
    for mapping in mappings {
        if mapping.filename.is_none() && mapping.prot & 4 != 0 {
            start = start.min(mapping.addr & !0xfff);
            end = end.max(mapping.addr.saturating_add(mapping.file_len));
        }
    }
    if start == u64::MAX {
        0
    } else {
        (end.saturating_add(0xfff) & !0xfff).saturating_sub(start) >> 12
    }
}

/// Kernel-test seam for `/proc/maps` loader-provenance coverage.
#[doc(hidden)]
pub fn __test_set_proc_image_mappings(
    task: u64,
    mappings: &[crate::process::LoadedMapping],
    main_program_path: &str,
) {
    set_proc_image_mappings(task, mappings, main_program_path);
}

/// Kernel-test cleanup for `/proc/maps` loader-provenance coverage.
#[doc(hidden)]
pub fn __test_clear_proc_image_mappings(task: u64) {
    drop(crate::proc_identity::update(task, |state| {
        state.text_pages = 0;
        state.mappings.take()
    }));
}

/// Whether the exec-image table is sorted by start and disjoint, so
/// a range lookup can binary-search it ([`proc_image_mapping_for_range`]).
fn image_mappings_indexed(mappings: &[ProcImageMapping]) -> bool {
    mappings.windows(2).all(|pair| pair[0].end <= pair[1].start)
}

fn proc_image_mapping_for_range(
    mappings: &[ProcImageMapping],
    indexed: bool,
    start: u64,
    end: u64,
) -> Option<(u64, u64, u64, alloc::string::String)> {
    // `indexed` means sorted by start and disjoint (checked once per
    // snapshot by the caller), so the only mapping that can contain
    // the range is the last one starting at or before it — the same
    // answer the linear scan gives, without scanning the whole exec
    // image table for every VMA.
    let found = if indexed {
        let next = mappings.partition_point(|mapping| mapping.start <= start);
        mappings[..next].last().filter(|mapping| end <= mapping.end)
    } else {
        mappings
            .iter()
            .find(|mapping| mapping.start <= start && end <= mapping.end)
    };
    found.and_then(|mapping| {
        let mut pathname = alloc::string::String::new();
        pathname.try_reserve_exact(mapping.pathname.len()).ok()?;
        pathname.push_str(&mapping.pathname);
        Some((
            mapping
                .file_offset
                .saturating_add(start.saturating_sub(mapping.start)),
            mapping.device,
            mapping.inode,
            pathname,
        ))
    })
}

pub(crate) fn proc_identity_fork(parent_task: u64, child_task: u64) {
    crate::proc_identity::inherit(parent_task, child_task);
    crate::proc_task::fork(parent_task, child_task);
    crate::task_events::inherit_name(parent_task, child_task);
}

/// Record the exec'd binary path for `/proc/[pid]/exe`. A relative
/// exec path is resolved against the caller's cwd so the link is
/// always absolute (Linux renders a resolved path here, never `./x`).
pub fn set_proc_exe(pid: u64, path: &str) {
    set_proc_exe_with_file(pid, path, None);
}

// Linux semantic reference (local reference HEAD
// b90c984d615e8ce2af96f5b1411a962d83fed2ad): fs/exec.c begin_new_exec,
// kernel/fork.c set_mm_exe_file/get_task_exe_file, and fs/proc/base.c
// proc_exe_link/proc_pid_get_link -> fs/namei.c nd_jump_link.
// Publish the display name and executable object together. Retire the old
// object outside the identity lock; its destructor may release VFS state.
pub(crate) fn set_proc_exe_with_file(
    pid: u64,
    path: &str,
    file: Option<Arc<dyn narf_filesystem::FileOps>>,
) {
    let file = file.map(|ops| executable_at(ops, &apply_chroot(path)));
    set_proc_exe_image(pid, path, file);
}

/// Record the program that the kernel starts `task` with, from the file at the
/// host path `path`.
pub fn set_proc_exe_at(task: u64, path: &str) {
    let path =
        resolve_vfs_symlink_path(path, true).unwrap_or_else(|| alloc::string::String::from(path));
    let file = crate::process::resolve_exec_file(&path);
    let file = file.map(|(ops, _)| executable_at(ops, &path));
    set_proc_exe_image(task, &alloc::format!("{HOST_ANCHORED}{path}"), file);
}

/// [`opened_executable`] on the mount that the host path `path` is on, for a program
/// that runs already. Who starts it (`umh`) asked before, and nobody writes to the
/// program that the system boots with.
fn executable_at(
    ops: Arc<dyn narf_filesystem::FileOps>,
    path: &str,
) -> crate::proc_identity::ExecutableFile {
    let active = mount_active_at(current_task_id(), path);
    let run = crate::fd::deny_write_access(&ops, active.as_deref());
    executable_running(ops, path, run.ok().flatten())
}

/// [`opened_executable`] on the mount that the host path `path` is on.
pub(crate) fn executable_running(
    ops: Arc<dyn narf_filesystem::FileOps>,
    path: &str,
    run: Option<Arc<narf_filesystem::write_count::WriteCount>>,
) -> crate::proc_identity::ExecutableFile {
    let mount = match current_mount_namespace() {
        Some(ns) => ns.mount_reference_at(path),
        None => narf_filesystem::registry().mount_reference_at(path),
    };
    let (mount, active) = match mount {
        Some((id, root, active)) => (Some((id, root)), Some(active)),
        None => (None, None),
    };
    opened_executable(ops, path, mount, active, run)
}

/// `do_open_execat`: the program `ops` was found at the host path `path`, on the
/// mount `mount` (its id, and whether it is the root of it) of the calling
/// task's namespace, whose superblock is `active`. `run` keeps it from being
/// written to, for as long as the program runs.
fn opened_executable(
    ops: Arc<dyn narf_filesystem::FileOps>,
    path: &str,
    mount: Option<(u64, bool)>,
    active: Option<Arc<narf_filesystem::SuperActive>>,
    run: Option<Arc<narf_filesystem::write_count::WriteCount>>,
) -> crate::proc_identity::ExecutableFile {
    use crate::fd::names;
    let (mount_id, mount_root) = mount.map_or((None, false), |(id, root)| (Some(id), root));
    let opened = crate::fd::open_without_descriptor(&ops, run, crate::fd::O_RDONLY);
    opened.hold_mount(active);
    let on = names::OpenedOn::of(current_task_id(), mount_id);
    let path = alloc::string::String::from(path);
    names::bind(&opened, &ops, path, on, mount_root);
    crate::proc_identity::ExecutableFile {
        ops,
        mount_id,
        mount_root,
        opened: Some(opened),
    }
}

fn set_proc_exe_image(pid: u64, path: &str, file: Option<crate::proc_identity::ExecutableFile>) {
    let exe = Arc::new(proc_absolute_path(pid, path));
    drop(crate::proc_identity::update(pid, |state| {
        (
            state.exe.replace(exe),
            core::mem::replace(&mut state.exe_file, file),
        )
    }));
}

/// Test-only: `task` runs no program, like a kernel thread.
pub(crate) fn __test_forget_program(task: u64) {
    drop(crate::proc_identity::update(task, |state| {
        (state.exe.take(), state.exe_file.take())
    }));
}

/// Following an actual procfs executable inode lands on the retained file.
/// A synthetic tree or ordinary symlink with the same spelling cannot jump.
fn proc_exe_node_landing(
    caller: u64,
    node: &dyn narf_filesystem::FileOps,
) -> Result<Option<crate::proc_identity::ExecutableFile>, narf_filesystem::FsError> {
    use narf_filesystem::procfs::pid_ext::PidExtFile;
    let Some(link) = node
        .as_any()
        .and_then(|node| node.downcast_ref::<PidExtFile>())
        .filter(|link| link.is_exe())
    else {
        return Ok(None);
    };
    let owner = proc_pid_to_tid(link.thread());
    if !ptrace_may_access_mode(caller, owner, PtraceCreds::Fs) {
        return Err(narf_filesystem::FsError::PermissionDenied);
    }
    Ok(executable_of(owner))
}

/// `/proc/[pid]/exe` hook, by a pid or a tid — None until the task has exec'd.
pub fn proc_exe_path(pid: u64) -> Option<alloc::string::String> {
    let task = proc_pid_to_tid(pid);
    executable_of(task)
        .and_then(|exe| executable_path(&exe))
        // Of a file outside the root it was started in.
        .or_else(|| {
            let name = executable_name_of(task)?;
            Some(name.trim_start_matches(HOST_ANCHORED).into())
        })
}

/// `d_path` of the program `exe`, for the calling task.
fn executable_path(exe: &crate::proc_identity::ExecutableFile) -> Option<alloc::string::String> {
    internal_file_path(&*exe.ops).or_else(|| Some(shown_path(&exe.opened.as_ref()?.name()?)))
}

/// `/proc/[pid]/cwd` hook — rendered from the target's pwd pin
/// (Refs #3177), so a renamed cwd reports its current name and an
/// unlinked one carries ` (deleted)`, neither of which the cwd
/// string can express. The host path is rendered in the READER's
/// root frame, as Linux `proc_pid_readlink`/`d_path` does. When no
/// pin renders, the string tables compose the same host spelling. `None` for a
/// task that has exited (`proc_cwd_link`: -ENOENT).
pub fn proc_cwd_path(pid: u64) -> Option<alloc::string::String> {
    let tid = proc_pid_to_tid(pid);
    let root = root_dir_prefix(tid).unwrap_or_else(|| alloc::string::String::from("/"));
    let string_host = compose_host_path(&root, &cwd_of(tid));
    let link = match pwd_pin(tid) {
        Some(pin) => match render_pin_host(tid, &pin) {
            PinRender::Path(host) => render_proc_link(&host, false),
            PinRender::Deleted => render_proc_link(&string_host, true),
            PinRender::Unavailable => render_proc_link(&string_host, false),
        },
        None => render_proc_link(&string_host, false),
    };
    (!has_left_fs(tid)).then_some(link)
}

/// Render `target` (a host-view absolute path) the way Linux's `d_path()`
/// would for a reader whose root is `reader_root`.
///
/// `d_path` (fs/d_path.c:265) walks to `current->fs->root` — the READER's
/// root, not the global one — so a path that IS the reader's root renders as
/// `/`, and one below it renders as the remainder. When the target is not
/// reachable from the reader's root, `prepend_path` fails and `d_path` leaves
/// the global path in the buffer: it does NOT add the `(unreachable)` marker,
/// which only `getcwd` prepends (fs/d_path.c:435).
fn d_path_from_root(target: &str, reader_root: &str) -> alloc::string::String {
    if reader_root.is_empty() || reader_root == "/" {
        return alloc::string::String::from(target);
    }
    if target == reader_root {
        return alloc::string::String::from("/");
    }
    if let Some(rest) = target.strip_prefix(reader_root) {
        if rest.starts_with('/') {
            return alloc::string::String::from(rest);
        }
    }
    alloc::string::String::from(target)
}

/// `/proc/[pid]/root` hook — the task's root directory, rendered in the
/// READER's root frame.
///
/// The stored prefix is host-view (`apply_chroot` composes paths with it), so
/// handing it back verbatim leaks a name that means nothing to a chrooted
/// reader. Linux never does that: `proc_pid_readlink` renders the target with
/// `d_path()` against the reader's own root (fs/proc/base.c:1815), so the
/// overwhelmingly common case — reader and target share a root, as every
/// process inside one container does — reads back as plain `/`.
///
/// This is load-bearing rather than cosmetic. A reader does not only
/// `readlink` this node, it OPENS it: PipeWire's access module opens
/// `/proc/<peer-pid>/root` to look for `.flatpak-info` and treats a failure as
/// "client is sandboxed", parking the connection until it is disconnected
/// (`src/modules/flatpak-utils.h`, `module-access.c`). With the host-view name
/// the open resolves inside the reader's chroot, finds nothing, and every
/// PipeWire client in the container hangs at connect.
///
/// `None` for a task that has exited (`proc_root_link`: -ENOENT).
pub fn proc_root_path(pid: u64) -> Option<alloc::string::String> {
    let tid = proc_pid_to_tid(pid);
    // From the target's root pin when it renders (Refs #3177): a
    // renamed root directory reports its current name, an unlinked
    // one ` (deleted)`. No root pin is the initial root, whose
    // string spelling is `/` unless the dual-write missed a chroot,
    // so the string table stays the fallback either way.
    let target = task_map_get(&ROOT_DIR_TABLE, fs_key(tid))
        .unwrap_or_else(|| alloc::string::String::from("/"));
    let link = match root_pin(tid) {
        Some(pin) => match render_pin_host(tid, &pin) {
            PinRender::Path(host) => render_proc_link(&host, false),
            PinRender::Deleted => render_proc_link(&target, true),
            PinRender::Unavailable => render_proc_link(&target, false),
        },
        None => render_proc_link(&target, false),
    };
    (!has_left_fs(tid)).then_some(link)
}

/// Store NUL-separated argv bytes for a task. /proc/[pid]/cmdline
/// reads this exact byte stream — Linux's shape is `argv[0]\0argv[1]\0...`.
pub fn set_proc_argv(pid: u64, argv: &[&str]) {
    let mut packed = alloc::vec::Vec::new();
    for s in argv {
        packed.extend_from_slice(s.as_bytes());
        packed.push(0);
    }
    set_proc_argv_packed(pid, packed);
}

/// Pre-packed variant — the caller already owns the NUL-separated bytes.
pub fn set_proc_argv_packed(pid: u64, packed: alloc::vec::Vec<u8>) {
    let packed = Arc::new(packed);
    drop(crate::proc_identity::update(pid, |state| {
        state.argv.replace(packed)
    }));
}

/// Set the per-task comm name, preserving the existing 15-character limit.
pub fn set_proc_comm(pid: u64, name: &str) {
    let names = publish_proc_comm(pid, name);
    crate::task_events::renamed(pid, names);
}

/// [`set_proc_comm`] without its tracepoint event, for which it returns the old
/// name and the new one.
fn publish_proc_comm(pid: u64, name: &str) -> Option<crate::task_events::Names> {
    let comm = crate::proc_identity::Comm::new(name);
    #[cfg(feature = "syscall-trace")]
    crate::syscall::syscall_trace_note_comm(pid, comm.as_str());
    crate::proc_identity::update(pid, |state| state.comm = Some(comm));
    crate::task_events::note_name(pid, comm.as_str())
}

/// Read-only accessor for the NUL-separated argv pack recorded
/// against `pid`. Used by `/proc/[pid]/cmdline` and by the execve
/// smoke tests to verify the post-load argv publish step.
pub fn proc_argv_of(pid: u64) -> alloc::vec::Vec<u8> {
    crate::proc_identity::read(proc_pid_to_tid(pid), |state| state.argv.clone())
        .flatten()
        .map(|bytes| bytes.as_ref().clone())
        .unwrap_or_default()
}

/// Read-only accessor for the comm name recorded against `pid`. Used
/// by `/proc/[pid]/comm` and by the execve smoke tests to confirm
/// the comm-from-argv[0]-basename step ran.
pub fn proc_comm_of(pid: u64) -> Option<alloc::string::String> {
    let tid = proc_pid_to_tid(pid);
    proc_comm_of_task(tid)
}

/// Map a `/proc/<pid>/task/<tid>` name back to the scheduler task it names.
///
/// `proc_thread_list` renders a thread as `report_pid_to(reader, outer_tid)`,
/// so the inverse is `accept_pid_from` followed by the tid tables. A thread
/// group LEADER has no `TASK_TO_LINUX_TID` row — its tid is its pid, which is
/// exactly how `linux_tid_for_task` resolves it.
pub(crate) fn task_of_visible_tid(tid: u64) -> Option<u64> {
    let outer = accept_pid_from(current_task_id(), tid)?;
    linux_tid_to_task_raw(outer).or_else(|| pid_to_task_raw(outer))
}

/// `/proc/<pid>/task/<tid>/comm` read hook — the THREAD's own name.
pub fn proc_thread_comm(tid: u64) -> Option<alloc::string::String> {
    proc_comm_of_task(task_of_visible_tid(tid)?)
}

/// The `task_state_array` letter of a live (not zombie) task, by Linux's
/// precedence (`task_state_index`): 't' ptrace-stopped, 'T' job-control
/// stopped, 'S' asleep in a syscall, 'R' running or runnable — including the
/// task reading its own state, which is on a CPU doing exactly that.
///
/// 'S' is TASK_INTERRUPTIBLE: a task parked inside a syscall — poll, futex,
/// read, wait4, nanosleep — is woken by a signal on NARF exactly as on Linux,
/// so it is interruptible. Reporting 'R' for every one of them made `ps`,
/// `top` and every process monitor show an idle desktop as hundreds of
/// running tasks.
fn live_task_state(task: u64) -> char {
    if crate::ptrace::is_task_ptrace_stopped(task) {
        't'
    } else if is_task_stopped(task) {
        'T'
    } else if task != current_task_id()
        && crate::user_task::with_user_task_ctx(task, |uc| {
            uc.parked_in_syscall.load(Ordering::Acquire)
        })
        .unwrap_or(false)
    {
        'S'
    } else {
        'R'
    }
}

/// [`live_task_state`], or 'Z' for a task that has exited and is not released:
/// a process that was not waited for, or a main thread whose process lives on.
fn task_state(task: u64) -> char {
    let zombie = crate::task::with_task_ref(task, |t| {
        t.state.load(Ordering::Acquire) == crate::task::TASK_ZOMBIE
    });
    match zombie {
        Some(true) => 'Z',
        _ => live_task_state(task),
    }
}

/// What `/proc` stat says a process has used, as `fs/proc/array.c::do_task_stat`
/// builds it: `whole` (the `/proc/<pid>/stat` view) sums the thread group,
/// otherwise it is the one thread's (`/proc/<pid>/task/<tid>/stat`); both
/// report the group's reaped children.
struct ProcStatUsage {
    /// Fields 14-17, in USER_HZ ticks.
    utime_ticks: u64,
    stime_ticks: u64,
    cutime_ticks: u64,
    cstime_ticks: u64,
    faults: narf_filesystem::procfs::ProcFaults,
}

fn proc_stat_usage(task: u64, whole: bool) -> ProcStatUsage {
    use narf_scheduler::cputime::ns_to_clock_t;
    let (own, children) = crate::task::with_task_ref(task, |task| {
        let group = &task.process_cputime;
        let own = if whole {
            group.group_usage().0
        } else {
            crate::proc_cpu_time::Usage::of_thread(&task.cputime)
        };
        (own, group.children_usage().0)
    })
    .unwrap_or_default();
    ProcStatUsage {
        utime_ticks: ns_to_clock_t(own.times.utime_ns),
        stime_ticks: ns_to_clock_t(own.times.stime_ns),
        cutime_ticks: ns_to_clock_t(children.times.utime_ns),
        cstime_ticks: ns_to_clock_t(children.times.stime_ns),
        faults: narf_filesystem::procfs::ProcFaults {
            minor: own.minor_faults,
            children_minor: children.minor_faults,
            major: own.major_faults,
            children_major: children.major_faults,
        },
    }
}

/// `/proc/<pid>/task/<tid>/stat` hook — the thread's own name and CPU time.
/// USER_HZ = 100, so one tick is 10 ms, matching `proc_task_info`.
pub fn proc_thread_stat(tid: u64) -> Option<narf_filesystem::procfs::ThreadStat> {
    let task = task_of_visible_tid(tid)?;
    let syscall = proc_task_syscall_frame(task);
    let used = proc_stat_usage(task, false);
    Some(narf_filesystem::procfs::ThreadStat {
        wchan: proc_wchan_of_frame(syscall),
        syscall,
        comm: proc_comm_of_task(task).unwrap_or_else(|| alloc::format!("task-{tid}")),
        utime_ticks: used.utime_ticks,
        stime_ticks: used.stime_ticks,
        faults: used.faults,
        state: task_state(task),
        tgid: task_to_pid_raw(task),
        processor: narf_scheduler::task_last_cpu(narf_scheduler::TaskId(task)).unwrap_or(0),
        priority: crate::proc_task::priority_of(task),
    })
}

/// `/proc/<pid>/{sched,schedstat,wchan,syscall}` hook — the per-task
/// scheduler accounting and, for a task parked inside a syscall, the frame it
/// is parked in.
///
/// Linux reads the same four files out of `task_struct` + `pt_regs`:
/// `se.sum_exec_runtime` (on-CPU ns), `nr_{voluntary,involuntary}_switches`,
/// and `task_current_syscall()`, which reports a frame only for a task that
/// is NOT on a CPU and leaves `/proc/<pid>/syscall` printing "running"
/// otherwise. NARF's park flag (`parked_in_syscall`) is exactly that
/// condition, and the saved register state is the same snapshot
/// `PTRACE_GETREGS` serves.
pub fn proc_sched_snapshot(pid: u64) -> narf_filesystem::procfs::ProcSchedSnapshot {
    proc_sched_snapshot_for_task(proc_pid_to_tid(pid))
}

/// A thread stack names the reader-visible TID, including a non-leader in a
/// nested PID namespace. Do not resolve it through the process-ID helper.
pub fn proc_thread_sched_snapshot(tid: u64) -> Option<narf_filesystem::procfs::ProcSchedSnapshot> {
    Some(proc_sched_snapshot_for_task(task_of_visible_tid(tid)?))
}

fn proc_sched_snapshot_for_task(task: u64) -> narf_filesystem::procfs::ProcSchedSnapshot {
    let (timeslices, voluntary_switches, involuntary_switches) = crate::task::switch_counts(task);
    let syscall = proc_task_syscall_frame(task);
    let wchan = proc_wchan_of_frame(syscall);
    let wait_site = wchan
        .as_ref()
        .and_then(|_| crate::handlers::parked_wait_site(task));
    let park_site = wchan
        .as_ref()
        .and_then(|_| crate::handlers::parked_park_site(task));
    // Not parked, but inside a syscall: on a CPU, or runnable after a
    // scheduling point.
    let running_in = if wchan.is_none() {
        crate::task::running_syscall(task)
            .and_then(|nr| crate::syscall::syscall_name_of_number(u64::from(nr)))
            .map(alloc::string::String::from)
    } else {
        None
    };
    let yield_site = running_in
        .as_ref()
        .and_then(|_| crate::handlers::yielded_site(task));
    let sched = read_sched_state(task);
    let (exec_start_ns, vruntime_ns, migrations) = crate::task::with_task_ref(task, |t| {
        let cputime = &t.cputime;
        (
            cputime.exec_start_ns(),
            cputime.vruntime_ns(),
            cputime.migrations(),
        )
    })
    .unwrap_or_default();
    let cpu = narf_scheduler::task_last_cpu(narf_scheduler::TaskId(task)).unwrap_or(0);
    let (load, numa) = crate::task::with_task_ref(task, |t| (t.cputime.load(), t.numa.summary()))
        .unwrap_or_default();
    let space = narf_scheduler::address_space_of_live(narf_scheduler::TaskId(task));
    narf_filesystem::procfs::ProcSchedSnapshot {
        load: narf_filesystem::procfs::ProcLoad {
            load_sum: load.load_sum,
            runnable_sum: load.runnable_sum,
            util_sum: load.util_sum,
            divider: load.divider(),
            last_update_ns: load.updated_ns,
            util_est: load.util_estimate(),
        },
        numa: narf_filesystem::procfs::ProcNuma {
            scan_seq: space.map(|space| numa_scan_passes(space.identity())),
            pages_migrated: numa.migrated,
            preferred_node: numa.preferred,
            total_faults: numa.total,
            group: numa.group,
            // Mostly there are none.
            faults: match numa.total {
                0 => alloc::vec::Vec::new(),
                _ => numa.faults.to_vec(),
            },
            group_faults: match numa.group {
                0 => alloc::vec::Vec::new(),
                _ => numa.group_faults.to_vec(),
            },
        },
        comm: proc_comm_of_task(task).unwrap_or_else(|| alloc::format!("task-{task}")),
        run_ns: thread_cpu_times(task).total_ns(),
        exec_start_ns,
        vruntime_ns,
        migrations,
        slice_ns: match sched.custom_slice {
            0 => narf_scheduler::tunables::base_slice_ns(),
            slice => slice,
        },
        dl_runtime_ns: sched.dl_runtime,
        dl_deadline_ns: sched.dl_deadline,
        node: numa_node_for_cpu(cpu) as usize,
        nodes: narf_memory::online_node_count() as usize,
        wait_ns: crate::task::run_delay_ns(task),
        timeslices,
        voluntary_switches,
        involuntary_switches,
        priority: crate::proc_task::priority_of(task),
        syscall,
        wchan,
        wait_site,
        park_site,
        running_in,
        yield_site,
    }
}

/// The handler a parked task is waiting in. A task parked outside a syscall
/// (or one still running) has no site to name, and Linux prints 0 for
/// exactly that case.
fn proc_wchan_of_frame(frame: Option<[u64; 9]>) -> Option<alloc::string::String> {
    frame
        .and_then(|frame| crate::syscall::syscall_name_of_number(frame[0]))
        .map(alloc::string::String::from)
}

/// `kernel/sched/syscalls.c::task_current_syscall()` — the syscall frame of a
/// task that is parked, as `[nr, arg0..arg5, sp, pc]`.
///
/// `None` for a task that is not parked inside a syscall, which is what makes
/// `/proc/<pid>/syscall` print "running": Linux fails the same way for a task
/// still on a CPU, because the frame it would read is being written.
///
/// The frame is decoded from where the task's entry path left its registers
/// (`UserTaskCtx::blocked_syscall_frame`, Linux's `task_pt_regs()`). Reading
/// `UserTaskCtx::state` instead, as this did, was wrong for any own-stack
/// park: only a few park paths refresh that snapshot, so a task parked in
/// `read`, `futex` or `wait4` showed an old trap's registers (`wchan` named
/// `tkill`, `pkey_free`, ...).
fn proc_task_syscall_frame(task: u64) -> Option<[u64; 9]> {
    if !crate::task::parked_in_syscall(task) {
        return None;
    }
    crate::user_task::with_user_task_ctx(task, |uctx| uctx.blocked_syscall_frame()).flatten()
}

/// `/proc/<pid>/task/<tid>/comm` write hook — what `pthread_setname_np` uses.
/// The name is already clamped to TASK_COMM_LEN-1 by procfs.
pub fn proc_set_thread_comm(tid: u64, name: &str) -> Result<(), narf_filesystem::FsError> {
    let task = task_of_visible_tid(tid).ok_or(narf_filesystem::FsError::NoSuchProcess)?;
    set_comm_of_own_thread(task, name)
}

/// Read the comm table by scheduler task id. Diagnostic filters run before
/// translating to a user-visible PID and must not feed a TaskId through
/// `proc_pid_to_tid` a second time.
pub fn proc_comm_of_task(tid: u64) -> Option<alloc::string::String> {
    crate::proc_identity::read(tid, |state| state.comm)
        .flatten()
        .map(|comm| alloc::string::String::from(comm.as_str()))
}

/// Copy a task's comm into `buf` without allocating (the OOM report runs when
/// the heap may be exhausted). Returns the copied length; 0 if unknown or
/// contended. Neither the identity owner nor a Task reference is cloned.
pub fn proc_comm_of_task_into(tid: u64, buf: &mut [u8; 16]) -> usize {
    crate::proc_identity::try_read(tid, |state| state.comm)
        .flatten()
        .map_or(0, |comm| {
            let bytes = comm.as_str().as_bytes();
            let n = bytes.len().min(buf.len());
            buf[..n].copy_from_slice(&bytes[..n]);
            n
        })
}

/// `proc_comm_of_task` for callers running in the timer trap, which can
/// interrupt a CPU already holding an identity lock — blocking there deadlocks
/// the machine the caller is trying to observe. Returns `None` on
/// contention; a missing name in a diagnostic line is the right trade.
#[cfg(feature = "unix-latency-trace")]
pub fn proc_comm_of_task_try(tid: u64) -> Option<alloc::string::String> {
    crate::proc_identity::try_read(tid, |state| {
        state
            .comm
            .map(|comm| alloc::string::String::from(comm.as_str()))
    })
    .flatten()
}

/// Timer-trap-safe argv lookup, keyed by TID (identity records are
/// tid-keyed despite their public accessors' `pid` parameter names — see
/// `proc_argv_of`, which resolves pid→tid before indexing). Returns the
/// NUL-separated pack; `None` on lock contention.
#[cfg(feature = "unix-latency-trace")]
pub fn proc_argv_of_task_try(tid: u64) -> Option<alloc::vec::Vec<u8>> {
    crate::proc_identity::try_read(tid, |state| {
        state.argv.as_ref().map(|bytes| bytes.as_ref().clone())
    })
    .flatten()
}

/// Match a `comm` string against comma-separated `trace_comm=` selectors. A
/// selector ending in `$` matches the complete name; others are prefixes. The
/// single definition of the selector grammar, shared by the tid-keyed lookup
/// below and the UNIXENQ/UNIXACC latency filter, so the two never drift.
pub fn comm_matches_selectors(comm: &str, prefixes: &str) -> bool {
    prefixes
        .split(',')
        .any(|selector| match selector.strip_suffix('$') {
            Some(exact) => !exact.is_empty() && comm == exact,
            None => !selector.is_empty() && comm.starts_with(selector),
        })
}

/// Check a task's Linux `comm` name against comma-separated prefixes without
/// cloning it. A selector ending in `$` matches the complete comm name; other
/// selectors retain prefix semantics. Diagnostic paths call this on every
/// syscall, so cloning the short comm string (and taking a second configuration
/// lock) would itself perturb the workload being traced.
pub fn proc_comm_of_task_matches(tid: u64, prefixes: &str) -> bool {
    crate::proc_identity::read(tid, |state| {
        state
            .comm
            .is_some_and(|comm| comm_matches_selectors(comm.as_str(), prefixes))
    })
    .unwrap_or(false)
}

// ── /proc/[pid]/comm writable hook ─────────────────────────────

/// Update comm from a procfs write. Linux ref: `comm_write` in
/// `fs/proc/base.c`. Truncates to 15 chars.
pub fn proc_set_comm(pid: u64, name: &str) -> Result<(), narf_filesystem::FsError> {
    // Identity is TaskId-keyed (see proc_comm_of); write under the TaskId so a
    // subsequent /proc/<pid>/comm read matches.
    set_comm_of_own_thread(proc_pid_to_tid(pid), name)
}

/// "if (same_thread_group(current, p)) set_task_comm(p, buffer); else count =
/// -EINVAL": a process names its own threads and nobody else's.
fn set_comm_of_own_thread(task: u64, name: &str) -> Result<(), narf_filesystem::FsError> {
    if !same_thread_group(current_task_id(), task) {
        return Err(narf_filesystem::FsError::InvalidData);
    }
    set_proc_comm(task, name);
    Ok(())
}

pub use crate::proc_task::{
    proc_coredump_filter_of, proc_oom_adj_of, proc_oom_score_of, proc_set_coredump_filter,
    proc_set_oom_adj,
};

/// /proc/self readlink hook — the calling process's pid in ITS OWN namespace
/// view (== `getpid()`), so `readlink(/proc/self)` yields a number the caller
/// can re-open. (Was the raw TaskId, a third number space that matched neither
/// getpid nor the /proc path numbers.)
pub fn proc_current_pid() -> u64 {
    let task = current_task_id();
    let outer = task_to_pid_raw(task).unwrap_or(task);
    report_pid_to(task, outer)
}

/// /proc/self + /proc/thread-self DIRECTORY-resolution hook — the caller's
/// OUTER ProcessId. `ProcPidDir` keys on the outer pid (that is what every
/// per-pid `/proc` renderer expects), so the "self" magic dirs resolve to the
/// same space the numeric `/proc/<N>` resolver produces.
pub fn proc_current_outer_pid() -> u64 {
    let task = current_task_id();
    task_to_pid_raw(task).unwrap_or(task)
}

/// /proc/thread-self hook — the calling THREAD's tid in its own pid-namespace
/// view (== `gettid()`), the `<tid>` half of `<tgid>/task/<tid>`
/// (fs/proc/thread_self.c: `task_pid_nr_ns(current, ns)`). Differs from
/// [`proc_current_pid`] for every CLONE_THREAD sibling.
pub fn proc_current_tid() -> u64 {
    linux_tid_for_task(current_task_id())
}

/// `/proc/<N>` numeric-resolution hook. `N` is a pid in the READER's PID
/// namespace; return the outer ProcessId the kernel keys on, or `None` when
/// the reader is namespaced and `N` names no process in its namespace (so
/// `/proc/<N>` is invisible — namespace isolation). Identity in the root
/// namespace, where every ProcessId (and, via the caller's identity fallback,
/// every TaskId) resolves to itself.
pub fn proc_pid_resolve(reader_view_pid: u64) -> Option<u64> {
    accept_pid_from(current_task_id(), reader_view_pid)
}

/// Translate an outer ProcessId into the CURRENT reader's namespace view for
/// listing surfaces (cgroup.procs), returning `None` when the process is not
/// visible in the reader's namespace so the caller drops it. Identity in the
/// root namespace / non-`container` builds.
pub fn proc_pid_report(outer: u64) -> Option<u64> {
    #[cfg(feature = "container")]
    {
        crate::pid_ns::ns_visible_inner(current_task_id(), outer)
    }
    #[cfg(not(feature = "container"))]
    {
        Some(outer)
    }
}

#[derive(Default)]
struct HiddenTaskTotals {
    count: usize,
    rss: u64,
    utime_ns: u64,
    stime_ns: u64,
    polls: u64,
    dispatches: u64,
}

/// `/proc/narf/tasks`: every scheduler task that `/proc` does not list (no
/// pid binding), with what it still holds. A task the scheduler keeps after
/// its process left `/proc` keeps its future, its kernel stack and, if it has
/// one, its address space — its resident pages and page tables — alive.
///
/// Header lines count scheduler tasks, `/proc`-visible ones, hidden ones,
/// hidden ones that still own an address space and those address spaces'
/// resident pages. Then one `group` line per (registry state, syscall, wait
/// site) with its count, resident pages and existing CPU accounting, and up to
/// 64 `task` lines. Groups and tasks with the most accumulated CPU time come
/// first; no additional hot-path instrumentation is installed.
pub fn narf_tasks_report() -> alloc::vec::Vec<u8> {
    use alloc::collections::BTreeMap;
    use core::fmt::Write as _;
    let mut ids = narf_scheduler::task_diagnostics();
    ids.sort_unstable_by(|a, b| {
        b.times
            .total_ns()
            .cmp(&a.times.total_ns())
            .then(a.id.cmp(&b.id))
    });
    let mut visible = 0usize;
    let mut hidden = 0usize;
    let mut hidden_as = 0usize;
    let mut hidden_rss = 0u64;
    let mut groups: BTreeMap<alloc::string::String, HiddenTaskTotals> = BTreeMap::new();
    let mut lines = alloc::string::String::new();
    let mut listed = 0usize;
    for diagnostic in ids.iter() {
        let id = diagnostic.id;
        let origin = diagnostic.origin;
        let spawned_at = diagnostic.site;
        let tid = id.raw();
        if task_to_pid_raw(tid).is_some() {
            visible += 1;
            continue;
        }
        hidden += 1;
        let task = crate::task::task_get(tid);
        let state = match task.as_ref() {
            None => "unregistered",
            Some(t) if t.state.load(Ordering::Acquire) == crate::task::TASK_ZOMBIE => "zombie",
            Some(_) => "live",
        };
        let last_pid = task.as_ref().map_or(0, |t| t.pid.load(Ordering::Relaxed));
        let frame = proc_task_syscall_frame(tid);
        let sys = proc_wchan_of_frame(frame).or_else(|| {
            crate::task::running_syscall(tid)
                .and_then(|nr| crate::syscall::syscall_name_of_number(u64::from(nr)))
                .map(alloc::string::String::from)
        });
        let site = crate::handlers::parked_wait_site(tid)
            .or_else(|| crate::handlers::parked_park_site(tid))
            .or_else(|| crate::handlers::yielded_site(tid));
        let space = narf_scheduler::address_space_of(id);
        let rss = space
            .as_ref()
            .map_or(0, |s| s.memory_stats().resident_pages);
        let as_refs = space
            .as_ref()
            .map_or(0, |s| Arc::strong_count(s).saturating_sub(1));
        if space.is_some() {
            hidden_as += 1;
            hidden_rss = hidden_rss.saturating_add(rss);
        }
        // The future's type path, trimmed to its last three segments.
        let short = {
            let mut cut = origin.len();
            for _ in 0..3 {
                match origin[..cut].rfind("::") {
                    Some(at) => cut = at,
                    None => {
                        cut = 0;
                        break;
                    }
                }
            }
            if cut == 0 {
                origin
            } else {
                &origin[cut + 2..]
            }
        };
        let key = alloc::format!(
            "{} origin={} spawned={}:{} as={} sys={} at={}",
            state,
            short,
            spawned_at.file(),
            spawned_at.line(),
            u8::from(space.is_some()),
            sys.as_deref().unwrap_or("-"),
            site.as_deref().unwrap_or("-"),
        );
        let totals = groups.entry(key).or_default();
        totals.count += 1;
        totals.rss = totals.rss.saturating_add(rss);
        totals.utime_ns = totals.utime_ns.saturating_add(diagnostic.times.utime_ns);
        totals.stime_ns = totals.stime_ns.saturating_add(diagnostic.times.stime_ns);
        totals.polls = totals.polls.saturating_add(diagnostic.polls);
        totals.dispatches = totals.dispatches.saturating_add(diagnostic.dispatches);
        if listed < 64 {
            listed += 1;
            let _ = writeln!(
                lines,
                "task tid={} pid={} comm={} {} as_rss={} as_refs={} cpu={} runnable={} utime_ns={} stime_ns={} polls={} dispatches={} sys={} at={} origin={}",
                tid,
                last_pid,
                proc_comm_of_task(tid).unwrap_or_default(),
                state,
                rss,
                as_refs,
                diagnostic.home_cpu,
                u8::from(diagnostic.runnable),
                diagnostic.times.utime_ns,
                diagnostic.times.stime_ns,
                diagnostic.polls,
                diagnostic.dispatches,
                sys.as_deref().unwrap_or("-"),
                site.as_deref().unwrap_or("-"),
                origin,
            );
        }
    }
    let mut s = alloc::string::String::new();
    let _ = writeln!(s, "sched_tasks {}", ids.len());
    let _ = writeln!(s, "proc_visible {}", visible);
    let _ = writeln!(s, "hidden {}", hidden);
    let _ = writeln!(s, "hidden_with_as {}", hidden_as);
    let _ = writeln!(s, "hidden_as_rss_pages {}", hidden_rss);
    let mut sorted: alloc::vec::Vec<_> = groups.into_iter().collect();
    sorted.sort_unstable_by(|a, b| {
        let runtime = |v: &HiddenTaskTotals| v.utime_ns.saturating_add(v.stime_ns);
        runtime(&b.1)
            .cmp(&runtime(&a.1))
            .then(b.1.count.cmp(&a.1.count))
    });
    for (key, totals) in sorted.iter().take(40) {
        let _ = writeln!(
            s,
            "group n={} rss_pages={} utime_ns={} stime_ns={} polls={} dispatches={} {}",
            totals.count,
            totals.rss,
            totals.utime_ns,
            totals.stime_ns,
            totals.polls,
            totals.dispatches,
            key
        );
    }
    s.push_str(&lines);
    s.into_bytes()
}

/// `/proc/narf/mm_orphans`: user address spaces whose page tables are still
/// live while no scheduler task reaches them, with what the weak registry
/// (`narf_memory::as_origin`) knows of each: strong references now and at
/// the last task's exit, the frame on that task's abandoned exit stack that
/// still held one (`.text` offset, 0 none), scheduler tasks still attached
/// (`mm_users`), and whether the first task attached is still in the task
/// registry (`live`, `zombie`, `unregistered`) or the scheduler (`sched`).
///
/// Header lines, then one `group` line per distinct description, largest
/// first, then up to 32 `orphan` lines.
pub fn narf_mm_orphans_report() -> alloc::vec::Vec<u8> {
    use alloc::collections::BTreeMap;
    use core::fmt::Write as _;
    let spaces = narf_scheduler::all_address_spaces();
    let mut owned: alloc::vec::Vec<u64> = spaces.iter().map(|a| a.root.raw()).collect();
    drop(spaces);
    owned.sort_unstable();
    let mut roots = alloc::vec::Vec::new();
    narf_memory::as_origin::for_each(|root, _| {
        if owned.binary_search(&root).is_err() {
            roots.push(root);
        }
    });
    let mut groups: BTreeMap<alloc::string::String, usize> = BTreeMap::new();
    let mut lines = alloc::string::String::new();
    let mut listed = 0usize;
    for root in roots.iter().copied() {
        let Some(info) = narf_memory::as_origin::info(root) else {
            continue;
        };
        let tid = info.owner_tid;
        let state = if tid == 0 {
            "none"
        } else {
            match crate::task::task_get(tid) {
                None => "unregistered",
                Some(t) if t.state.load(Ordering::Acquire) == crate::task::TASK_ZOMBIE => "zombie",
                Some(_) => "live",
            }
        };
        let sched = tid != 0
            && narf_scheduler::address_space_of_live(narf_scheduler::TaskId(tid)).is_some();
        let (file, line) = info.origin.map_or(("?", 0), |o| (o.file(), o.line()));
        let opt = |v: Option<usize>| {
            v.map_or(alloc::string::String::from("-"), |v| alloc::format!("{v}"))
        };
        let key = alloc::format!(
            "origin={}:{} owner={}{} strong={} exit_strong={} held_site={:#x} held_by_owner={} mm_users={}",
            file,
            line,
            state,
            if sched { "+sched" } else { "" },
            opt(info.strong),
            opt(info.exit_strong),
            info.held_site,
            u8::from(info.held_tid != 0 && info.held_tid == tid),
            opt(info.user_tasks.map(|u| u as usize)),
        );
        if listed < 32 {
            listed += 1;
            let _ = writeln!(
                lines,
                "orphan root={:#x} tid={} held_tid={} {}",
                root, tid, info.held_tid, key
            );
        }
        *groups.entry(key).or_insert(0) += 1;
    }
    let (exits, held) = narf_memory::as_origin::exit_counts();
    let mut s = alloc::string::String::new();
    let _ = writeln!(s, "orphans {}", roots.len());
    let _ = writeln!(s, "exits {}", exits);
    let _ = writeln!(s, "exits_stack_held {}", held);
    let mut sorted: alloc::vec::Vec<_> = groups.into_iter().collect();
    sorted.sort_unstable_by(|a, b| b.1.cmp(&a.1));
    for (key, count) in sorted.iter().take(40) {
        let _ = writeln!(s, "group n={} {}", count, key);
    }
    s.push_str(&lines);
    s.into_bytes()
}

/// `/proc/narf/mm_holders`: who holds the address spaces that
/// `/proc/narf/mm_orphans` lists with no task left (`mm_users` 0) but a
/// strong reference. Sweeps all RAM for words equal to their `Arc` address
/// ([`narf_memory::as_origin::scan_ram_for_arcs`]) and groups the hits by the
/// nearest kernel-image word before them (a vtable, `.rodata` or `.text`
/// address, as a `.text`-relative offset) and its distance in words: an owner
/// repeats one layout once per leaked space, stale copies scatter. Then the
/// first hits raw, with their surrounding words. Slow; read on demand.
pub fn narf_mm_holders_report() -> alloc::vec::Vec<u8> {
    use alloc::collections::BTreeMap;
    use core::fmt::Write as _;
    extern "C" {
        static __text_start: u8;
        static __rodata_end: u8;
    }
    let image_lo = core::ptr::addr_of!(__text_start) as u64;
    let image_hi = core::ptr::addr_of!(__rodata_end) as u64;
    let spaces = narf_scheduler::all_address_spaces();
    let mut owned: alloc::vec::Vec<u64> = spaces.iter().map(|a| a.root.raw()).collect();
    drop(spaces);
    owned.sort_unstable();
    let mut roots = alloc::vec::Vec::new();
    narf_memory::as_origin::for_each(|root, _| {
        if owned.binary_search(&root).is_err() {
            roots.push(root);
        }
    });
    let mut targets: alloc::vec::Vec<u64> = roots
        .iter()
        .filter_map(|&root| narf_memory::as_origin::info(root))
        .filter(|info| info.strong.is_some_and(|s| s > 0) && info.user_tasks == Some(0))
        .map(|info| info.arc)
        .filter(|&arc| arc != 0)
        .collect();
    targets.sort_unstable();
    targets.dedup();
    let mut patterns: BTreeMap<(i64, u64), usize> = BTreeMap::new();
    let mut raw = alloc::string::String::new();
    let mut hits = 0usize;
    narf_memory::as_origin::scan_ram_for_arcs(&targets, |phys, words, at| {
        hits += 1;
        let in_image = |w: u64| w >= image_lo && w < image_hi;
        let key = (0..at)
            .rev()
            .find(|&k| in_image(words[k]))
            .map(|k| ((at - k) as i64, words[k] - image_lo))
            .or_else(|| {
                (at + 1..words.len())
                    .find(|&k| in_image(words[k]))
                    .map(|k| (-((k - at) as i64), words[k] - image_lo))
            })
            .unwrap_or((0, 0));
        *patterns.entry(key).or_insert(0) += 1;
        if hits <= 8 {
            let _ = write!(raw, "hit phys={:#x} words", phys);
            for (k, w) in words.iter().enumerate() {
                let mark = if k == at { "*" } else { "" };
                if in_image(*w) {
                    let _ = write!(raw, " {}img+{:#x}", mark, w - image_lo);
                } else {
                    let _ = write!(raw, " {}{:#x}", mark, w);
                }
            }
            raw.push('\n');
        }
    });
    let mut s = alloc::string::String::new();
    let _ = writeln!(s, "targets {}", targets.len());
    let _ = writeln!(s, "hits {}", hits);
    let mut sorted: alloc::vec::Vec<_> = patterns.into_iter().collect();
    sorted.sort_unstable_by(|a, b| b.1.cmp(&a.1));
    for ((dist, word), count) in sorted.iter().take(30) {
        let _ = writeln!(s, "pattern n={} dist={} img+{:#x}", count, dist, word);
    }
    s.push_str(&raw);
    s.into_bytes()
}

/// /proc enumerator — every live PROCESS (thread-group leader, keyed in
/// `PID_TO_TASK` by its outer ProcessId) that is visible in the READER's PID
/// namespace, reported as the reader's inner pid. A namespaced reader sees
/// only its own namespace; the root namespace sees every process by its outer
/// pid. (Was every raw TaskId — threads included, un-namespaced.)
pub fn proc_list_pids() -> alloc::vec::Vec<u64> {
    let reader = current_task_id();
    let outers: alloc::vec::Vec<u64> = pid_task_snapshot()
        .into_iter()
        .map(|(pid, _)| pid)
        .collect();
    #[cfg(feature = "container")]
    {
        outers
            .into_iter()
            .filter_map(|outer| crate::pid_ns::ns_visible_inner(reader, outer))
            .collect()
    }
    #[cfg(not(feature = "container"))]
    {
        let _ = reader;
        outers
    }
}

fn proc_stat_tty(tid: u64) -> (u64, i64) {
    // stat fields 7-8: controlling terminal device (tty_nr) + its foreground
    // process group (tpgid). `task_ctty` resolves the boot-console default and
    // the setsid-detached state; the fg pgrp is TASK-space, rendered in the
    // reader's namespace like pgrp/session. No ctty → tty_nr 0, tpgid -1
    // (Linux). Linux dev_t = (major << 8) | minor: tty<N> (4,N); ttyS0 (4,64); pts/N
    // (136,N).
    match task_ctty(tid) {
        None => (0, -1),
        Some(ctty) => {
            let (tty_nr, fg) = if let Some(port) = narf_filesystem::console_tty::port_by_id(ctty) {
                (port.rdev(), port.fg_pgrp())
            } else {
                // `tty_devnum`: new_encode_dev(MKDEV(136, index)) — the
                // controlling-tty key is the pty's system-wide id, so map it
                // to its index within its devpts instance.
                match narf_filesystem::devfs_pty::pty_index(ctty) {
                    Some(index) => (
                        (u64::from(index) & 0xff)
                            | (136u64 << 8)
                            | ((u64::from(index) & !0xff) << 12),
                        narf_filesystem::devfs_pty::pty_fg_pgrp(ctty),
                    ),
                    None => (0, 0),
                }
            };
            let tpgid = if fg == 0 { -1 } else { pgid_to_user(fg) as i64 };
            (tty_nr, tpgid)
        }
    }
}

/// /proc/[pid]/* metadata accessor.
pub fn proc_task_info(
    pid: u64,
    query: narf_filesystem::procfs::TaskInfoQuery,
) -> Option<narf_filesystem::procfs::ProcTaskInfo> {
    use narf_filesystem::procfs::{ProcTaskInfo, TaskInfoQuery};
    // Don't gate on "is on a ready queue" — the currently-running
    // task has been popped from its queue for polling and would
    // fail that check while it's the very task asking. Treat any
    // pid that matches the caller OR a queued task as live.
    let current = current_task_id();
    // `pid` is the outer ProcessId: the procfs `/proc/<N>` resolver already
    // translated the reader's namespace-local path number into the outer pid
    // (see `proc_pid_resolve`), so every kernel-state lookup below keys on it
    // directly and no hook double-translates. The reported pid field is
    // rendered back into the READER's namespace view (`visible_pid`); identity
    // in the root namespace.
    let visible_pid = report_pid_to(current, pid);
    // Visible PID → scheduler TaskId. NARF allocates process ids and
    // scheduler task ids from separate spaces (a process's pid is NOT its
    // tid), so every liveness / address-space probe below goes through the
    // pid→tid map rather than using `TaskId(pid)` directly (which is only
    // correct when the two coincide).
    let mapped_tid = pid_to_task_raw(pid);
    let tid = mapped_tid.unwrap_or(pid);
    // The task registry is the /proc-visibility window (Linux semantics):
    // it holds every task from spawn registration to reap, so a pid whose
    // pid→tid binding resolves to a registered Task is /proc-visible in
    // EVERY state — running on any CPU, parked, or an exited-but-unreaped
    // zombie (reported as state Z with its real PPid until the parent
    // reaps). The ready-queue scans below can NOT stand in for this: the
    // executor pops a slot off its per-CPU queue for the whole time it
    // polls the task, so a child actively running on another CPU is
    // invisible to both `all_task_ids` and `address_space_of` — exactly
    // the window in which systemd PID 1 forks a service and immediately
    // reads /proc/<child>/stat's PPid ("is process N my child"); a miss
    // there surfaces as ESRCH. Gating on `mapped_tid` keeps a recycled-
    // but-unmapped pid from resolving through a numerically-coincident
    // live tid. systemd's child tracking also depends on the zombie arm:
    // it peeks waitid(..., WNOWAIT) and then reads /proc/<pid>/stat's
    // PPid BEFORE the real reap.
    // The raw task-id fallback is for tasks with no process binding at all
    // (boot init, test harnesses). A task that belongs to a DIFFERENT
    // process is not process `pid`: when pids and task ids run through the
    // same small numbers, a stale or never-allocated `/proc/<n>` otherwise
    // resolved to whatever unrelated task happened to own task id `n`.
    if mapped_tid.is_none() && task_to_pid_raw(tid).is_some_and(|owner| owner != pid) {
        return None;
    }
    let task = crate::task::task_get(tid);
    let zombie = task
        .as_ref()
        .map(|t| t.state.load(Ordering::Acquire) == crate::task::TASK_ZOMBIE)
        .unwrap_or(false);
    // Liveness: a registered Task under a real pid→tid binding, or (for
    // contexts that never register a Task — boot init, test harnesses)
    // the caller itself (the running task is popped off its ready queue
    // while polling, so it wouldn't match the queue scan). The queue scan
    // and the address-space probe are fallbacks for a BOUND pid only:
    // scheduler TaskIds and process ids share one small-number space, so
    // a queued kernel task (no pid binding at all) must not make its
    // TaskId answer as a /proc pid. Without this gate a released
    // thread's tid kept resolving whenever its number coincided with a
    // parked kernel task's id, and /proc/<tid>/stat stayed open long
    // after the thread was reaped (issue #3081).
    let live = zombie
        || (mapped_tid.is_some() && task.is_some())
        || tid == current
        || (mapped_tid.is_some()
            && (narf_scheduler::all_task_ids().iter().any(|t| t.0 == tid)
                || narf_scheduler::address_space_of_live(narf_scheduler::TaskId(tid)).is_some()));
    if !live {
        return None;
    }
    // The thread whose own state is asked for.
    let thread = match query {
        TaskInfoQuery::Thread(visible) => task_of_visible_tid(visible)
            .filter(|&thread| thread == tid || task_to_pid_raw(thread) == Some(pid))?,
        _ => tid,
    };
    // lookup/stat ownership checks do not need an mm, argv, descriptors,
    // thread census or signal table. htop performs these for every proc file
    // it opens, often several times per PID during one refresh.
    if query == TaskInfoQuery::Identity {
        let credentials = read_uidgid(tid);
        return Some(ProcTaskInfo {
            pid: visible_pid,
            comm: proc_comm_of_task(tid).unwrap_or_else(|| {
                if pid == 0 {
                    alloc::string::String::from("kernel")
                } else {
                    alloc::format!("task-{pid}")
                }
            }),
            uid: credentials.euid,
            gid: credentials.egid,
            ..Default::default()
        });
    }
    if query == TaskInfoQuery::Cmdline {
        return Some(ProcTaskInfo {
            pid: visible_pid,
            cmdline: proc_argv_of(pid),
            ..Default::default()
        });
    }
    // The group's mm — Linux `proc_mem_open` -> `mm_access(task)` reads
    // `task->mm`, which every CLONE_THREAD sibling shares, for as long as the
    // task lives. The scheduler's live registry is that lifetime: it holds a
    // task's address space from spawn and through every exec swap until its
    // slot drops. A ready-queue scan is not: it misses a task while a CPU is
    // polling it (the slot is off-queue for the whole poll) or while it is
    // staged in a remote wake inbox, and after an exec during a poll the
    // requeued slot still carries the torn-down pre-exec mm until its next
    // dispatch. Each of those rendered an empty /proc/1/maps to every reader
    // but PID 1 itself. So:
    //   1. the task's own live address space;
    //   2. the READER's own mm when the reader belongs to this thread group
    //      (CLONE_THREAD implies CLONE_VM, so it is the same AddressSpace).
    //      Keying this on `tid == current` alone left a sibling thread reading
    //      /proc/self/maps with NO mm whenever the leader was running on
    //      another CPU — an empty maps file, which glibc's
    //      pthread_getattr_np turns into ENOENT;
    //   3. any other live member of the group.
    // An unrelated reader never falls back to its own mm.
    let reader_in_group = tid == current || task_to_pid_raw(current) == Some(pid);
    let as_arc = narf_scheduler::address_space_of_live(narf_scheduler::TaskId(tid))
        .or_else(|| {
            if reader_in_group {
                current_address_space()
            } else {
                None
            }
        })
        .or_else(|| {
            // The group's reverse index (Linux walks `signal->thread_head`),
            // not a scan of every task in the system: a process whose own
            // mm is not live here (an exited leader, a zombie) used to cost
            // a full registry walk per /proc file read. The index may lag a
            // reap or an exec into another group, so re-check membership.
            let mut found = None;
            for_each_group_member(pid, |member| {
                if member == tid
                    || !crate::task::with_task_ref(member, |t| t.pid.load(Ordering::Acquire) == pid)
                        .unwrap_or(false)
                {
                    return true;
                }
                found = narf_scheduler::address_space_of_live(narf_scheduler::TaskId(member));
                found.is_none()
            });
            found
        });
    if query == TaskInfoQuery::Statm {
        let stats = as_arc
            .as_ref()
            .map(|space| space.memory_stats())
            .unwrap_or_default();
        return Some(ProcTaskInfo {
            pid: visible_pid,
            vm_size_bytes: stats.mapped_bytes,
            resident_pages: stats.resident_pages,
            shared_resident_pages: stats.shared_resident_pages,
            text_pages: crate::proc_identity::read(tid, |state| state.text_pages).unwrap_or(0),
            data_stack_bytes: stats.data_stack_bytes,
            mm_identity: as_arc.as_ref().map_or(0, |space| space.identity()),
            ..Default::default()
        });
    }
    if query == TaskInfoQuery::Stat {
        let stats = as_arc
            .as_ref()
            .map(|space| space.memory_stats())
            .unwrap_or_default();
        let (tty_nr, tpgid) = proc_stat_tty(tid);
        let used = proc_stat_usage(tid, true);
        return Some(ProcTaskInfo {
            pid: visible_pid,
            comm: proc_comm_of_task(tid).unwrap_or_else(|| {
                if pid == 0 {
                    alloc::string::String::from("kernel")
                } else {
                    alloc::format!("task-{pid}")
                }
            }),
            state: if zombie { 'Z' } else { live_task_state(tid) },
            ppid: parent_of_get(pid)
                .map(|parent| report_pid_to(current, task_to_pid_raw(parent).unwrap_or(parent)))
                .unwrap_or(0),
            pgrp: pgid_to_user(read_pgid(tid)),
            session: pgid_to_user(read_sid(tid)),
            tty_nr,
            tpgid,
            utime_ticks: used.utime_ticks,
            stime_ticks: used.stime_ticks,
            cutime_ticks: used.cutime_ticks,
            cstime_ticks: used.cstime_ticks,
            faults: used.faults,
            num_threads: thread_group_live_count(pid),
            starttime_ticks: seen_start_ticks(tid),
            vm_size_bytes: stats.mapped_bytes,
            resident_pages: stats.resident_pages,
            processor: narf_scheduler::task_last_cpu(narf_scheduler::TaskId(tid)).unwrap_or(0),
            priority: crate::proc_task::priority_of(tid),
            ..Default::default()
        });
    }
    // brk top — the break is ADDRESS-SPACE state now (not per-task), so read it
    // off the group's AS. This also gives every CLONE_VM thread the same `[heap]`
    // range in its /proc/<tid>/maps (per-task keying showed threads no heap).
    let brk_top = as_arc.as_ref().map(|as_arc| as_arc.brk_top()).unwrap_or(0);
    // Stack top — the exclusive high end of the user-stack region. Read
    // it off the group's AS (like `brk_top` above): the loader jitters the
    // stack top per exec (`kaslr::user_stack_top`), so a fixed constant
    // here would report a startstack the process never had. Falls back to
    // the nominal top for a task whose AS predates a loader run.
    let stack_top = as_arc
        .as_ref()
        .map(|as_arc| as_arc.stack_top())
        .filter(|&t| t != 0)
        .unwrap_or(crate::process::DEFAULT_USER_STACK_TOP);
    // VMAs — walk the task's AS regions table. Linux's
    // /proc/[pid]/maps tags certain ranges with brackets ([heap], [stack]).
    use narf_filesystem::procfs::ProcVma;
    use narf_memory::RegionPerms;
    let mut vmas = alloc::vec::Vec::new();
    // A maps chunk is one bounded step of the traversal; the whole
    // snapshot remains for smaps/numa_maps, whose accounting is
    // whole-mm by shape.
    let maps_chunk = match query {
        TaskInfoQuery::MapsChunk { from, limit } => Some((from, limit as usize)),
        _ => None,
    };
    if matches!(query, TaskInfoQuery::Maps | TaskInfoQuery::Vmas) || maps_chunk.is_some() {
        if let Some(as_arc) = &as_arc {
            let image_mappings = proc_image_mappings_snapshot(tid);
            let start_brk = handler_sys_brk::brk_arena(as_arc).0;
            let stack_top = as_arc.stack_top();
            // Per-mmap file identity, carried by the file-owner rows so it
            // follows munmap splits, mremap and fork exactly as the mapping
            // does. Consulted before the exec image table: an owner row is
            // authoritative for its range, while the exec table is never
            // retired by a later munmap.
            // `d_path` renders relative to the READER's root
            // (`current->fs->root`); a path outside it stays absolute.
            // LINUX-GAP: `d_path` appends " (deleted)" once the dentry is
            // unlinked; NARF keeps no dentry state here, so an unlinked
            // mapped file still renders its original path.
            // The reader's root is invariant across the whole snapshot:
            // resolve it once here instead of re-taking the fs-key and
            // root-dir shard locks for every file-backed VMA, which made
            // maps generation pay two spinlock acquisitions plus BTreeMap
            // lookups per line.
            let reader_root = reader_root_prefix(current_task_id());
            // Whether the exec-image table can be binary-searched:
            // sorted by start and disjoint, checked once per snapshot
            // rather than linearly scanning the table per VMA.
            let image_indexed = image_mappings
                .as_deref()
                .is_some_and(|mappings| image_mappings_indexed(mappings));
            // Keep maps on a metadata-only API. Neither NUMA policy nor
            // any physical backing/COW refcount is consulted for it.
            // The snapshot is taken before the append closure borrows
            // `vmas`, so the vector can be reserved once for the whole
            // snapshot instead of copying at every doubling.
            enum RegionSnapshot {
                Maps(alloc::vec::Vec<narf_memory::RegionMetadata>),
                Numa(alloc::vec::Vec<narf_memory::NumaRegionSnapshot>),
            }
            let snapshot = if let Some((from, limit)) = maps_chunk {
                RegionSnapshot::Maps(as_arc.regions_metadata_snapshot_from(from, limit))
            } else if query == TaskInfoQuery::Maps {
                RegionSnapshot::Maps(as_arc.regions_metadata_snapshot())
            } else {
                RegionSnapshot::Numa(as_arc.numa_regions_snapshot())
            };
            // A chunk consults only the owner rows overlapping it;
            // cloning the whole owner table per chunk would put the
            // unbounded cost back, once per bounded step.
            let owners = match (&snapshot, maps_chunk) {
                (RegionSnapshot::Maps(regions), Some(_)) => match (regions.first(), regions.last())
                {
                    (Some(first), Some(last)) => crate::mapped_file::proc_mappings_snapshot_range(
                        as_arc.identity(),
                        first.base.as_u64(),
                        last.base.as_u64().saturating_add(last.len),
                    ),
                    _ => alloc::vec::Vec::new(),
                },
                _ => crate::mapped_file::proc_mappings_snapshot(as_arc.identity()),
            };
            let _ = vmas.try_reserve(match &snapshot {
                RegionSnapshot::Maps(regions) => regions.len(),
                RegionSnapshot::Numa(regions) => regions.len(),
            });
            let mut append_vma =
                |r: narf_memory::RegionMetadata,
                 detail: Option<&narf_memory::NumaRegionSnapshot>| {
                    // Diagnostics must remain fallible under heap pressure.
                    if vmas.try_reserve(1).is_err() {
                        return;
                    }
                    let base = r.base.as_u64();
                    let end = base + r.len;
                    let prot = r.perms.prot_only();
                    let (numa_policy, numa_nodemask) = if detail.is_some() {
                        // `show_numa_map`: the mapping's policy in the process
                        // shown, else that task's.
                        let policy = vma_policy_in(as_arc.identity(), base)
                            .unwrap_or_else(|| task_policy(tid));
                        (
                            policy.mode,
                            mpol_effective_nodemask(policy, online_mems_allowed(tid)),
                        )
                    } else {
                        (0, 0)
                    };
                    // `vma_is_initial_heap` and `vma_is_initial_stack`.
                    let label: &'static str = if base < brk_top && start_brk < end {
                        "[heap]"
                    } else if stack_top != 0 && base <= stack_top && stack_top <= end {
                        "[stack]"
                    } else {
                        ""
                    };
                    // `show_map_vma`: `pgoff = vm_pgoff << PAGE_SHIFT` of the VMA's
                    // own start, so a VMA split off an owner row (mprotect) reports
                    // the offset of its first byte.
                    // A protected subrange can split a VMA inside the same owner.
                    // Only the predecessor can contain its start; it may end in a gap.
                    let next = owners.partition_point(|owner| owner.base <= base);
                    let owner = owners[..next].last().filter(|o| base - o.base < o.len);
                    let owned = owner.and_then(|o| {
                        let file = o.provenance.as_ref()?;
                        Some((
                            o.file_offset.saturating_add(base - o.base),
                            file.device,
                            file.inode,
                            file.pathname
                                .as_deref()
                                .map(|path| strip_root_prefix(reader_root.as_deref(), path)),
                        ))
                    });
                    let (file_offset, device, inode, pathname) = owned.unwrap_or_else(|| {
                        proc_image_mapping_for_range(
                            image_mappings.as_deref().map_or(&[], |m| m.as_slice()),
                            image_indexed,
                            base,
                            end,
                        )
                        .map(|(file_offset, device, inode, pathname)| {
                            (file_offset, device, inode, Some(pathname))
                        })
                        .unwrap_or((0, 0, 0, None))
                    });
                    vmas.push(ProcVma {
                        start: base,
                        end,
                        vm_flags: owner.map_or_else(Default::default, |m| m.vm_flags),
                        advice: owner.map_or(0, |m| m.madvise),
                        readable: prot.contains(RegionPerms::READ),
                        writable: prot.contains(RegionPerms::WRITE),
                        executable: prot.contains(RegionPerms::EXEC),
                        // From the UN-stripped perms — prot_only() drops the
                        // SHARED bit. Feeds maps' s/p column.
                        shared: r.perms.contains(RegionPerms::SHARED),
                        file_offset,
                        device,
                        inode,
                        pathname,
                        label,
                        numa_policy,
                        numa_nodemask,
                        numa_node_pages: detail
                            .map_or([0; narf_memory::frame::MAX_NUMA_NODES], |d| d.node_pages),
                        resident_pages: detail.map_or(0, |d| d.resident_pages),
                        kernel_page_kb: r.kernel_page_kb,
                    });
                };
            match snapshot {
                RegionSnapshot::Maps(regions) => {
                    for r in regions {
                        append_vma(r, None);
                    }
                }
                RegionSnapshot::Numa(regions) => {
                    for r in regions {
                        append_vma(
                            narf_memory::RegionMetadata {
                                base: r.base,
                                len: r.len,
                                perms: r.perms,
                                kernel_page_kb: r.kernel_page_kb,
                            },
                            Some(&r),
                        );
                    }
                }
            }
        }
        return Some(ProcTaskInfo {
            pid: visible_pid,
            brk_top,
            stack_top,
            mm_identity: as_arc.as_ref().map_or(0, |space| space.identity()),
            vmas,
            ..Default::default()
        });
    }
    // Comm name — from the task identity (written at exec time
    // or via prctl(PR_SET_NAME)). Falls back to a "task-N"
    // default when no name has been set.
    let comm = proc_comm_of_task(thread).unwrap_or_else(|| {
        if pid == 0 {
            alloc::string::String::from("kernel")
        } else {
            alloc::format!("task-{}", pid)
        }
    });
    // cmdline — argv preserved at exec time. Empty for bare-spawn
    // tasks (initramfs init / shell) until their argv is recorded.
    let cmdline = proc_argv_of(pid);
    let memory_stats = as_arc
        .as_ref()
        .map(|as_arc| as_arc.memory_stats())
        .unwrap_or_default();
    let (tty_nr, tpgid) = proc_stat_tty(tid);
    // stat fields 4-6, 14, 22: parentage + CPU + start time. `tid` (hoisted
    // above) resolves the accounting tables (they key on TaskId); PARENT_OF
    // keys on the visible pid.
    // One pass over the disposition table; it is behind a lock.
    let dispositions = sig_disposition_masks(thread);
    let ids = read_uidgid(thread);
    let (_, voluntary_switches, involuntary_switches) = crate::task::switch_counts(thread);
    let used = proc_stat_usage(tid, true);
    Some(ProcTaskInfo {
        // Report the pid the reader asked for (its namespace view), not the
        // outer ProcessId — stat field 1 must echo /proc/<N>.
        pid: visible_pid,
        comm,
        // `fs/proc/array.c::task_state_array` — 'T' (stopped) at 0x04, 't'
        // (tracing stop) at 0x08, 'Z' (zombie) at 0x20, selected by the HIGHEST
        // set bit (`task_state_index`), so this order is Linux's precedence.
        // Reporting 'R' for a stopped task made `ps` and every monitor show a
        // ptrace-stopped or job-control-stopped process as running, and left a
        // tracer with no way to confirm from /proc that its tracee had stopped.
        state: task_state(thread),
        brk_top,
        stack_top,
        cmdline,
        vmas,
        vm_size_bytes: memory_stats.mapped_bytes,
        resident_pages: memory_stats.resident_pages,
        peak_vm_bytes: memory_stats.peak_mapped_bytes,
        peak_resident_pages: memory_stats.peak_resident_pages,
        // Counting them walks the tables, so only `status` pays for it.
        page_table_pages: as_arc
            .as_ref()
            .filter(|_| matches!(query, TaskInfoQuery::Basic | TaskInfoQuery::Thread(_)))
            .map_or(0, |space| space.page_table_frames() as u64),
        shmem_resident_pages: memory_stats.shmem_resident_pages,
        exec_bytes: memory_stats.exec_bytes,
        swapped_pages: memory_stats.swapped_pages,
        hugetlb_bytes: memory_stats.hugetlb_bytes,
        shared_resident_pages: memory_stats.shared_resident_pages,
        text_pages: crate::proc_identity::read(tid, |state| state.text_pages).unwrap_or(0),
        data_stack_bytes: memory_stats.data_stack_bytes,
        mm_identity: as_arc.as_ref().map_or(0, |space| space.identity()),
        locked_bytes: memory_stats.locked_bytes,
        // `mm->pinned_vm << (PAGE_SHIFT - 10)` in `task_mem`.
        pinned_bytes: as_arc.as_ref().map_or(0, |space| {
            crate::locked_vm::pinned_vm(space.identity()).saturating_mul(4096)
        }),
        data_bytes: memory_stats
            .data_stack_bytes
            .saturating_sub(memory_stats.stack_bytes),
        stack_bytes: memory_stats.stack_bytes,
        // PARENT_OF values are parent TaskIds — translate to the parent's
        // outer ProcessId, then into the READER's namespace view. This is the
        // field systemd's `pidref_is_my_child` compares against its own
        // getpid()==1: rendering it in outer space made every service log
        // "Supervising process N which is not our child" (project_pidns_flow_model).
        ppid: parent_of_get(pid)
            .map(|t| report_pid_to(current, task_to_pid_raw(t).unwrap_or(t)))
            .unwrap_or(0),
        // pgrp/session are held in TaskId space; render them in the reader's
        // visible-pid + namespace view (same boundary getpgid()/getsid() use).
        pgrp: pgid_to_user(read_pgid(tid)),
        session: pgid_to_user(read_sid(tid)),
        tty_nr,
        tpgid,
        utime_ticks: used.utime_ticks,
        stime_ticks: used.stime_ticks,
        cutime_ticks: used.cutime_ticks,
        cstime_ticks: used.cstime_ticks,
        faults: used.faults,
        starttime_ticks: seen_start_ticks(tid),
        // Effective uid/gid from the task's credential — surfaced as
        // the status Uid:/Gid: lines. Defaults to 0/0 (root) for tasks that
        // never called setuid/setgid, matching NARF's default identity.
        uid: ids.euid,
        gid: ids.egid,
        uids: [ids.uid, ids.euid, ids.suid, ids.fsuid].map(|uid| uid_to_user(current, uid)),
        gids: [ids.gid, ids.egid, ids.sgid, ids.fsgid].map(|gid| gid_to_user(current, gid)),
        groups: read_groups(thread)
            .into_iter()
            .map(|gid| gid_to_user(current, gid))
            .collect(),
        voluntary_switches,
        involuntary_switches,
        mems_allowed: narf_scheduler::task_mems_allowed(thread)
            & u64::MAX
                .checked_shr(64 - narf_memory::online_node_count())
                .unwrap_or(0),
        // Live thread count of this thread-group (visible pid keys the table).
        num_threads: thread_group_live_count(pid),
        umask: umask_of(thread),
        sig_pending: signal_pending_private(thread),
        sig_shared_pending: signal_pending_shared(thread),
        sig_queued: crate::cred::read(thread, |cred| {
            cred.ucounts.get(crate::ucounts::Counted::Signals) as u64
        }),
        sig_queue_limit: rlimit_owner(tid).snapshot()[RLIMIT_SIGPENDING].cur,
        sig_blocked: signal_mask_of(thread),
        sig_ignored: dispositions.0,
        sig_caught: dispositions.1,
        cpus_allowed: task_cpus_allowed(thread),
        nr_cpus: narf_lib::smp::cpu_count(),
        caps: {
            // A task without a credential of its own has the FULL set by design
            // (`Caps::boot`), so init still reports unconfined — which is
            // what systemd's unit-capability check expects of PID 1, and
            // the reason the renderer hardcoded it. Everything that has
            // actually narrowed its credential now reports what it holds.
            let c = read_caps(thread);
            [
                c.inheritable,
                c.permitted,
                c.effective,
                c.bounding,
                c.ambient,
            ]
        },
        no_new_privs: read_prctl(thread).no_new_privs,
        seccomp_mode: crate::seccomp::mode_of(thread),
        seccomp_filters: crate::seccomp::filter_count_of(thread) as u32,
        spec_store_bypass: crate::speculation::status_value(
            thread,
            crate::speculation::PR_SPEC_STORE_BYPASS,
        ),
        spec_indirect_branch: crate::speculation::status_value(
            thread,
            crate::speculation::PR_SPEC_INDIRECT_BRANCH,
        ),
        processor: narf_scheduler::task_last_cpu(narf_scheduler::TaskId(thread)).unwrap_or(0),
        priority: crate::proc_task::priority_of(thread),
        // `get_task_tracer` is pid-keyed and returns the tracer's pid, so
        // it goes back out through the reader's namespace like every other
        // pid in this file. A tracer the reader cannot see reports 0 —
        // Linux does the same, rather than leaking a pid from a namespace
        // the reader has no business observing.
        tracer_pid: crate::ptrace::get_task_tracer(task_to_linux_tid_raw(thread).unwrap_or(pid))
            .map(|tracer| report_pid_to(tid, tracer))
            .unwrap_or(0),
        // `try_with_table`, never `with_table`: a stat-family syscall on a
        // `/proc/self` fd reaches here (owners → task_info) while ALREADY
        // holding this task's fd-table lock, and that lock is a non-reentrant
        // IrqSafeSpinLock — a blocking re-acquire self-deadlocks with IF=0.
        // The non-blocking read falls back to the floor on contention, which
        // mirrors Linux reading `fdtable::max_fds` locklessly under RCU. The
        // stat-path callers also clone their FileOps out of the lock first, so
        // this guard is defence-in-depth (it also protects the fatal-fault
        // VMA dump, which calls proc_task_info from any faulting context).
        fd_table_size: fd::try_with_table(thread, |t| t.fd_table_size())
            // Floored at NR_OPEN_DEFAULT (64), Linux's initial table size.
            // This is BEST-EFFORT: `try_with_table` returns None when the
            // shard or table lock is momentarily contended (a sibling thread
            // mid-fd-syscall, or the re-entrant stat path), and we then report
            // the 64 floor rather than block. So for a process with >64 fds a
            // racing read can understate FDSize — an accepted trade to keep
            // /proc introspection non-blocking (no in-tree consumer relies on
            // the exact capacity; an exact lock-free AtomicU64 is the eventual
            // fix, matching Linux's RCU `fdtable::max_fds`).
            .unwrap_or(0)
            .max(64),
    })
}

/// `(ignored, caught)` signal masks — Linux `collect_sigign_sigcatch`.
///
/// ```text
/// for_each_signal(k = t->sighand->action) {
///         if (k->sa.sa_handler == SIG_IGN)      sigaddset(ign, i);
///         else if (k->sa.sa_handler != SIG_DFL) sigaddset(catch, i);
/// }
/// ```
///
/// SIG_DFL appears in neither mask: a caller that finds a signal in neither set
/// knows the default action applies.
fn sig_disposition_masks(task: u64) -> (u64, u64) {
    const SIG_DFL: u64 = 0;
    const SIG_IGN: u64 = 1;
    let Some(sighand) = sighand_of(task) else {
        return (0, 0);
    };
    let table = sighand.lock();
    let mut ignored = 0u64;
    let mut caught = 0u64;
    // The table is indexed BY signal number (slot 0 unused), exactly as
    // `sigaction_lookup_full` reads it; bit N-1 of each mask is signal N
    // (`render_sigset_t`). Reading slot `index` as signal `index + 1` moved
    // every disposition up one bit — a SIGHUP handler read as SIGINT, so
    // systemd refused Type=notify-reload services ("lacks handler for reload
    // signal") — and pushed signal 64 off the end of the mask.
    for (signum, action) in table.iter().enumerate() {
        let bit = match u32::try_from(signum) {
            Ok(signum @ 1..=64) => sig_bit(signum),
            _ => continue,
        };
        match action.handler {
            SIG_IGN => ignored |= bit,
            SIG_DFL => {}
            _ => caught |= bit,
        }
    }
    (ignored, caught)
}

/// This task's file-creation mask (`current->fs->umask`), with Linux's
/// default of 0022.
fn umask_of(task: u64) -> u32 {
    let key = fs_key(task);
    UMASK_TABLE
        .lock()
        .as_ref()
        .and_then(|m| m.get(&key).copied())
        .unwrap_or(UMASK_DEFAULT)
}

/// The task's CPU affinity as a plain bitmask.
///
/// An unregistered task has never narrowed its affinity, so it may run
/// anywhere — Linux reports the full online set there, not an empty one,
/// and an empty mask would read as "pinned to no CPU at all".
fn task_cpus_allowed(task: u64) -> narf_lib::cpumask::CpuMask {
    let online = narf_lib::smp::online_bitmap();
    match narf_scheduler::task_affinity(narf_scheduler::TaskId(task)) {
        Some(set) => set.mask() & online,
        None => online,
    }
}

// ── Extended /proc/[pid]/* public accessors ────────────────────────
//
// Called by `narf_filesystem::procfs::pid_ext` via fn-pointer hooks
// wired in `cross_crate_init::install_proc_ext_hooks`.

/// Return the full rlimit table for `pid` as `[(cur, max); 16]`.
/// Indices follow RLIMIT_* numbering (0=CPU, 3=STACK, 7=NOFILE, …).
pub fn rlimits_of(pid: u64) -> [(u64, u64); 16] {
    // /proc hands this accessor an outer ProcessId. Snapshot the complete
    // process-owned object under its lock, not independent READ_ONCE words.
    let key = proc_pid_to_tid(pid);
    let row = rlimit_owner(key).snapshot();
    let mut out = [(0u64, 0u64); 16];
    for (i, p) in row.iter().enumerate() {
        out[i] = (p.cur, p.max);
    }
    out
}

/// The nice value of scheduler task `task` (`task_nice(current)`).
pub(crate) fn nice_of_task(task: u64) -> i32 {
    read_nice(task)
}

/// Return the environ block for `pid` (NUL-separated key=value bytes).
/// Returns empty Vec when no environ has been recorded.
pub fn proc_environ_of(pid: u64) -> alloc::vec::Vec<u8> {
    crate::proc_identity::read(proc_pid_to_tid(pid), |state| state.environ.clone())
        .flatten()
        .map(|bytes| bytes.as_ref().clone())
        .unwrap_or_default()
}

/// Return the packed ELF auxv bytes for `pid`.  Each entry is two
/// little-endian u64s (key, value).  AT_NULL (0, 0) terminates.
pub fn proc_auxv_of(pid: u64) -> alloc::vec::Vec<u8> {
    crate::proc_identity::read(proc_pid_to_tid(pid), |state| state.auxv.clone())
        .flatten()
        .map(|bytes| bytes.as_ref().clone())
        .unwrap_or_else(|| alloc::vec![0u8; 16])
}

/// Packed auxv bytes keyed by scheduler task id directly (no pid
/// translation) — `PR_GET_AUXV` reads the caller's own saved vector.
pub(crate) fn auxv_of_task(task: u64) -> alloc::vec::Vec<u8> {
    crate::proc_identity::read(task, |state| state.auxv.clone())
        .flatten()
        .map(|bytes| bytes.as_ref().clone())
        .unwrap_or_else(|| alloc::vec![0u8; 16])
}

/// Record NUL-separated environ for a scheduler task at execve time. Procfs
/// readers translate their visible process ID to this key before lookup.
pub fn set_proc_environ(task: u64, envp: &[&str]) {
    let mut packed = alloc::vec::Vec::new();
    for s in envp {
        packed.extend_from_slice(s.as_bytes());
        packed.push(0);
    }
    let packed = Arc::new(packed);
    drop(crate::proc_identity::update(task, |state| {
        state.environ.replace(packed)
    }));
}

/// Record packed auxv (key, value) pairs for a scheduler task at execve time.
/// Procfs readers translate their visible process ID to this key before lookup;
/// AT_NULL is appended automatically.
pub fn set_proc_auxv_pairs(task: u64, aux: &[(u64, u64)]) {
    let mut packed: alloc::vec::Vec<u8> = alloc::vec::Vec::with_capacity((aux.len() + 1) * 16);
    for (key, val) in aux {
        packed.extend_from_slice(&key.to_le_bytes());
        packed.extend_from_slice(&val.to_le_bytes());
    }
    packed.extend_from_slice(&0u64.to_le_bytes());
    packed.extend_from_slice(&0u64.to_le_bytes());
    let packed = Arc::new(packed);
    drop(crate::proc_identity::update(task, |state| {
        state.auxv.replace(packed)
    }));
}

/// Return the backing description for fd `n` of `pid`.  Shaped like
/// a Linux `/proc/[pid]/fd/<n>` symlink target.  Returns `None` when
/// the fd or task doesn't exist.
/// The open fd numbers for `pid`, ascending — backs `/proc/<pid>/fd`
/// enumeration. Keyed the same way as [`fd_path_of`] so a per-fd lookup
/// and the directory listing agree.
pub fn proc_fd_list(pid: u64) -> alloc::vec::Vec<u32> {
    crate::fd::open_fds(proc_pid_to_tid(pid))
}

/// `Some(target_pid)` iff fd `n` of `pid` is a pidfd — backs the
/// `Pid:`/`NSpid:` lines of `/proc/<pid>/fdinfo/<n>` (Linux
/// `fs/pidfs.c::pidfd_show_fdinfo`). systemd 258's `pidfd_get_pid()`
/// parses the `Pid:` line to resolve a `pidfd_spawn`-minted pidfd when
/// pidfs/PIDFD_GET_INFO is unavailable; without it every service spawn
/// fails ENOTTY.
pub fn proc_fd_pidfd_pid(pid: u64, n: u32) -> Option<u64> {
    // `pid` is the outer ProcessId of the /proc/<pid> owner; the fd table is
    // keyed by TaskId, so resolve pid→tid first (proc_pid_to_tid). The stored
    // pidfd target is an outer ProcessId; the fdinfo `Pid:` line is the
    // target's pid in the READER's namespace (Linux fs/pidfs.c) so systemd's
    // pidfd_get_pid() fallback sees a number consistent with the pid it holds.
    let tid = proc_pid_to_tid(pid);
    crate::fd::with_table(tid, |t| t.get(n).and_then(|e| e.ops.pidfd_target_pid()))
        .flatten()
        .map(|outer| report_pid_to(current_task_id(), outer))
}

fn fd_path_string_of(pid: u64, n: u32) -> Option<alloc::string::String> {
    // `pid` is the outer ProcessId; the fd/path tables key on TaskId, so
    // resolve pid→tid. Getting this wrong made /proc/self/fd/<n> unresolvable —
    // systemd execs its executor via `execve("/proc/self/fd/N")`, so an empty
    // resolution turned every service spawn into EBADF (project_pidns_flow_model).
    fd_path_for_task(proc_pid_to_tid(pid), n)
}

/// `/proc/<pid>/fd/<n>` target of a file with no name in the namespace — what
/// Linux's pseudo-filesystem `d_dname` produces: `socket:[ino]` (sockfs),
/// `pipe:[ino]` (pipefs), `net:[ino]` (nsfs), `anon_inode:<name>`
/// (anon_inodefs, e.g. `anon_inode:[eventfd]`). `lsof`/`ss -p` match sockets
/// by that inode, and tools tell eventfds from timerfds by the name.
///
/// Never starts with `/`: fexecve via `/proc/self/fd/N` uses that to decide
/// between re-resolving a path and exec'ing the fd's own bytes.
fn pathless_fd_link(ops: &dyn narf_filesystem::FileOps) -> alloc::string::String {
    use narf_filesystem::inode_id::PseudoFs;
    if let Some(name) = ops.anon_name() {
        return alloc::format!("anon_inode:{name}");
    }
    // `fs/nsfs.c::ns_dname`: `<type>:[<inum>]`.
    #[cfg(feature = "container")]
    if let Some(ns) = ops
        .as_any()
        .and_then(|any| any.downcast_ref::<crate::namespaces::NsFd>())
    {
        return ns.link_text();
    }
    let dev = ops.inode_attrs().dev;
    if dev != 0 && dev == PseudoFs::Sock.dev() {
        return alloc::format!("socket:[{}]", ops.ino());
    }
    if dev != 0 && dev == PseudoFs::Pipe.dev() {
        return alloc::format!("pipe:[{}]", ops.ino());
    }
    // What is left is a file that has no name here: one whose name was
    // removed (the path helpers send an unlinked file this way so that it is
    // reached as an object, never by a path that no longer leads to it), a
    // file on a kernel-internal mount (`/memfd:<name> (deleted)` is rendered
    // only by `fd_path_of`, because callers of this treat a `/` as a path to
    // reopen), or a class nobody has named yet.
    "anon_inode:[FileOps]".into()
}

/// `d_path` of a file on a kernel-internal mount, which no path in the
/// namespace leads to: one created unlinked there
/// ([`narf_filesystem::FileOps::internal_name`], `/memfd:<name> (deleted)`),
/// or a dma-buf (`dmabuffs_dname`, `/dmabuf:<name>` — NARF's are unnamed).
pub(crate) fn internal_file_path(
    ops: &dyn narf_filesystem::FileOps,
) -> Option<alloc::string::String> {
    if let Some(name) = ops.internal_name() {
        return Some(alloc::format!("/{name} (deleted)"));
    }
    let dev = ops.inode_attrs().dev;
    (dev != 0 && dev == narf_filesystem::inode_id::PseudoFs::DmaBuf.dev())
        .then(|| alloc::string::String::from("/dmabuf:"))
}

/// `d_path` of a file that was opened by path, for the calling task.
fn shown_path(name: &crate::fd::names::FileName) -> alloc::string::String {
    let shown = strip_chroot_prefix(current_task_id(), &name.path);
    if name.deleted {
        alloc::format!("{shown} (deleted)")
    } else {
        shown
    }
}

pub fn fd_path_of(pid: u64, n: u32) -> Option<narf_filesystem::procfs::ProcFdSnapshot> {
    let tid = proc_pid_to_tid(pid);
    let (pos, flags, ops, name) = crate::fd::with_table(tid, |table| {
        let entry = table.get(n)?;
        Some((
            table.offset(n)?,
            table.status_flags(n)?,
            entry.ops.clone(),
            table
                .description(n)
                .and_then(|description| description.name()),
        ))
    })
    .flatten()?;
    // `proc_fd_link` + `d_path`. A file on a kernel-internal mount reads its
    // `d_dname` text. A file opened by path reads that path — the one its
    // open file carries, so the same for every descriptor, thread and
    // process that holds it, and following a rename — relative to the
    // READER's root (`current->fs->root`; a path outside it stays absolute),
    // with ` (deleted)` once the name is gone. musl's and Bun's realpath
    // open `O_PATH` and read this. Anything else reads its class.
    //
    // The internal-mount and deleted texts are display-only: the path
    // helpers the exec and open paths consult (`fd_path_string_of`,
    // `fd_path_for_task`) report no `/` path for such a file, so fexecve
    // still runs the fd's own bytes rather than looking the text up.
    let path = match (internal_file_path(&*ops), &name) {
        (Some(path), _) => path,
        (None, Some(name)) => shown_path(name),
        (None, None) => pathless_fd_link(&*ops),
    };
    Some(narf_filesystem::procfs::ProcFdSnapshot {
        path,
        info: narf_filesystem::procfs::ProcFdInfo {
            pos,
            flags,
            mnt_id: crate::file_handle::kernel_mount_id(&*ops)
                .or_else(|| name.and_then(|name| name.mount_id))
                .unwrap_or(0),
            ino: ops.ino(),
        },
        file: narf_filesystem::procfs::ProcFdFile(Some(ops)),
    })
}

/// Return an fd path for an internal scheduler TaskId. Syscall handlers must
/// use this rather than `fd_path_of`: the latter intentionally interprets
/// its first argument as a Linux PID for procfs. Treating a TaskId as a PID
/// misroutes a lookup whenever it numerically collides with another process's
/// PID (as systemd's forked mount helpers routinely do).
///
/// The answer is a path (it starts with `/`) only while that path leads to
/// the file. A file whose name was removed or is covered is reached as an
/// object, like one that never had a name: its path leads nowhere, or to a
/// different file.
pub(crate) fn fd_path_for_task(task: u64, n: u32) -> Option<alloc::string::String> {
    let (ops, name) = crate::fd::with_table(task, |t| {
        Some((
            t.get(n)?.ops.clone(),
            t.description(n).and_then(|description| description.name()),
        ))
    })
    .flatten()?;
    Some(match name {
        Some(name) if name.leads_there() => strip_chroot_prefix(task, &name.path),
        _ => pathless_fd_link(&*ops),
    })
}

/// The name an open file would carry for `path`: the directory part with its
/// symlinks resolved, as `open` records it. `rename`, `unlink` and `rmdir`
/// report the names they changed in this form (`crate::fd::names`).
pub(crate) fn open_file_name(path: &str) -> alloc::string::String {
    let (dir, leaf) = match path.rsplit_once('/') {
        Some(("", leaf)) => ("/", leaf),
        Some((dir, leaf)) => (dir, leaf),
        None => return alloc::string::String::from(path),
    };
    let dir =
        resolve_vfs_symlink_path(dir, true).unwrap_or_else(|| alloc::string::String::from(dir));
    alloc::format!("{}/{leaf}", dir.trim_end_matches('/'))
}

/// The chroot prefix `task`'s paths render relative to, if it has
/// one other than the initial root. Resolved once by callers that
/// strip it from many paths (maps generation), so the shard locks
/// behind it are taken once per snapshot, not once per path.
fn reader_root_prefix(task: u64) -> Option<alloc::string::String> {
    task_map_get(&ROOT_DIR_TABLE, fs_key(task)).filter(|prefix| prefix != "/")
}

/// `path` rendered relative to a prefix from [`reader_root_prefix`];
/// a path outside the prefix stays absolute.
fn strip_root_prefix(prefix: Option<&str>, path: &str) -> alloc::string::String {
    if let Some(prefix) = prefix {
        if let Some(rest) = path.strip_prefix(prefix) {
            if rest.is_empty() {
                return alloc::string::String::from("/");
            }
            if rest.starts_with('/') {
                return alloc::string::String::from(rest);
            }
        }
    }
    alloc::string::String::from(path)
}

/// Strip the task's chroot prefix from a host-absolute path, yielding the
/// path as the (possibly chrooted) task sees it. No-op for un-chrooted
/// tasks. Used so `/proc/<pid>/fd/<n>` and similar surfaces report paths a
/// chrooted process can actually re-open.
fn strip_chroot_prefix(task: u64, path: &str) -> alloc::string::String {
    strip_root_prefix(reader_root_prefix(task).as_deref(), path)
}

/// The pid of the init process, of the system and of every pid namespace.
pub(crate) const INIT_PID: u64 = 1;

/// `sig_kernel_only`: no program can block, catch or ignore these.
const fn kernel_only_signal(signum: u32) -> bool {
    matches!(signum, 9 | 19)
}

/// `is_global_init`. A namespace's init has another pid outside.
fn is_global_init(task: u64) -> bool {
    task_to_pid_raw(task) == Some(INIT_PID)
}

/// Whether `task` is of a process with `SIGNAL_UNKILLABLE`.
pub(crate) fn signal_unkillable(task: u64) -> bool {
    crate::task::with_task_ref(task, |t| t.group_exec.unkillable.load(Ordering::Acquire))
        .unwrap_or(false)
}

pub(crate) fn set_signal_unkillable(task: u64, unkillable: bool) {
    crate::task::with_task_ref(task, |t| {
        t.group_exec.unkillable.store(unkillable, Ordering::Release)
    });
}

/// Init has no handler for `signum`, so it does not want it, and the default
/// action is not for it. SIGKILL and SIGSTOP do not count: if one of them got
/// as far as being pending, it is from the kernel or an ancestor namespace.
fn default_action_is_not_for(task: u64, signum: u32) -> bool {
    !kernel_only_signal(signum) && signal_unkillable(task)
}

/// Linux `sig_ignored()`: an unblocked signal with SIG_IGN or an implicit
/// ignore/continue default is discarded at generation time, and for init one
/// that it has no handler for. Blocked signals remain pending because the
/// disposition can change before unblocking, and a tracer gets to observe
/// otherwise-ignored signals.
///
/// `force` says that SIGKILL and SIGSTOP are for the init of a pid namespace
/// as well ([`GroupSigInfo::forces`]). The system's takes neither.
pub(crate) fn signal_ignored_at_generation(task: u64, signum: u32, force: bool) -> bool {
    if kernel_only_signal(signum) {
        // A tracer may stop init, but not kill it.
        return (is_global_init(task) || !force && signal_unkillable(task))
            && (signum == 9 || !crate::ptrace::is_traced(task));
    }
    if signal_mask_of(task) & sig_bit(signum) != 0 {
        return false;
    }
    if crate::ptrace::is_traced(task) {
        return false;
    }
    match sigaction_lookup_full(task, signum as usize) {
        Some(action) if action.handler > 1 => false,
        Some(action) if action.handler == 1 => true,
        _ => {
            matches!(
                default_signal_action(signum),
                DefaultAction::Ignore | DefaultAction::Continue
            ) || signal_unkillable(task)
        }
    }
}

/// Send `signum` to the one thread `task` — Linux `send_signal_locked(sig, info,
/// t, PIDTYPE_PID)`. Returns how many siginfos wait in its private set, or `None`
/// if a realtime signal found no room (the sender reports -EAGAIN).
pub(crate) fn raise_thread_signal(task: u64, signum: u32, info: GroupSigInfo) -> Option<usize> {
    // Reject signal 0: it's the POSIX null signal (existence probe), never a
    // real signal. Setting pending bit 0 would later be taken by the delivery
    // loop as a Terminate-default "signal 0". Bit-N-=-signal-N caps the
    // representable range at 63 (see SIGNAL_PENDING).
    if signum == 0 || signum > 64 {
        return Some(0);
    }
    // [PROBE] Name the SENDER of a termination signal aimed at a systemd
    // manager/helper or any task in the user-957 session cgroup — to find who
    // (PID1's job logic? logind? a timeout escalation?) tears down user@957
    // before its manager can exec `systemd --user`. cgevt_trace-gated and
    // limited to termination signals so the common per-signal path (SIGCHLD,
    // SIGCONT, timers) pays nothing.
    #[cfg(feature = "cgroup")]
    if narf_filesystem::cgroupfs::cgevt_trace_enabled() && matches!(signum, 6 | 15) {
        let tgt_comm = proc_comm_of_task(task).unwrap_or_default();
        let tgt_pid = task_to_pid_raw(task).unwrap_or(task);
        let tgt_cg = narf_filesystem::cgroupfs::cgroup_path_of(tgt_pid);
        if tgt_comm == "systemd"
            || tgt_comm.starts_with("(sd")
            || tgt_comm.starts_with("(systemd")
            || tgt_cg.contains("user-957")
        {
            let sender = current_task_id();
            let sender_pid = task_to_pid_raw(sender).unwrap_or(sender);
            let sender_comm = proc_comm_of_task(sender).unwrap_or_default();
            use core::fmt::Write as _;
            let _ = writeln!(
                narf_console::Writer,
                "SIGSEND sig={} -> pid={} comm={} cg={} FROM pid={} comm={}",
                signum,
                tgt_pid,
                tgt_comm,
                tgt_cg,
                sender_pid,
                sender_comm
            );
        }
    }
    let what = info.errno_and_code();
    // Job-control stop/continue bookkeeping (SIGCONT resume + stop/cont
    // mutual cancellation) runs before the pending bit is set.
    let resumed_stopped_task = signal_stopcont_interaction(task, signum);
    if signal_ignored_at_generation(task, signum, info.forces(task)) {
        crate::task_events::signal_generated(task, signum, what, false, || SignalResult::Ignored);
        // prepare_signal(SIGCONT) resumes stopped threads even when the signal
        // itself is then discarded. The ordinary notify path would have fired
        // this wake after setting the pending bit; preserve just the wake.
        if resumed_stopped_task {
            wake_signal(task);
            #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
            if prefer_resumed_child_handoff(&narf_scheduler::online_cpu_set().mask()) {
                narf_scheduler::stackful::note_urgent_wake_preempt(task);
            }
        }
        return Some(0);
    }
    let (sent, result) = post_thread_signal(task, signum, info, resumed_stopped_task);
    crate::task_events::signal_generated(task, signum, what, false, || result);
    sent
}

/// End the thread `task` because its process exits or execs, or got a SIGKILL:
/// `sigaddset(&t->pending.signal, SIGKILL)`. Whether the process would ignore a
/// SIGKILL is not asked, for init may exit and exec like any other.
pub(crate) fn zap_thread(task: u64) {
    let resumed = signal_stopcont_interaction(task, 9);
    let _ = post_thread_signal(task, 9, GroupSigInfo::Sender(SI_USER), resumed);
}

/// The part of [`raise_thread_signal`] for a signal that is not ignored.
fn post_thread_signal(
    task: u64,
    signum: u32,
    info: GroupSigInfo,
    resumed_stopped_task: bool,
) -> (Option<usize>, SignalResult) {
    let sent = send_signal(task, task, signum, info);
    let result = sent.result();
    let raised = match sent {
        Sent::Pending => None,
        Sent::Full => return (None, result),
        Sent::Raised {
            depth, was_empty, ..
        } => {
            signal_raise_notify(task, signum, was_empty);
            Some(depth)
        }
    };
    if signum == 9 {
        // `complete_signal` / `zap_other_threads`: no stop or trap holds the
        // thread any more.
        crate::jobctl::killed(task);
    }
    let Some(depth) = raised else {
        return (Some(0), result);
    };
    // On SMP the parent consuming CLD_CONTINUED and the resumed child can run
    // concurrently, so prefer the child on the sender's CPU when it is local.
    // On UP this would overwrite notify_cldstop's waiter-first hint and
    // let the following stop replace the unconsumed continued state.
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    if resumed_stopped_task
        && prefer_resumed_child_handoff(&narf_scheduler::online_cpu_set().mask())
    {
        narf_scheduler::stackful::note_urgent_wake_preempt(task);
    }
    (Some(depth), result)
}

/// Send `signum` to the one thread `task` from the running one, which for a
/// SIGPIPE or SIGXFSZ is the same: `send_sig(sig, t, 0)`.
pub fn raise_signal_pending(task: u64, signum: u32) {
    let _ = raise_thread_signal(task, signum, GroupSigInfo::Sender(SI_USER));
}

/// Whom a signal comes from, for its siginfo.
pub(crate) enum GroupSigInfo {
    /// The kernel (`SEND_SIG_PRIV`): SI_KERNEL.
    Kernel,
    /// The running task: this `si_code` and its pid. With SI_USER also
    /// `SEND_SIG_NOINFO`.
    Sender(i32),
    /// A queued payload (`sigqueue`/`rt_sigqueueinfo`/`pidfd_send_signal`
    /// with info, SIGIO band records).
    Queued(QueuedSiginfo),
}

impl GroupSigInfo {
    /// `TP_STORE_SIGINFO`: its `si_errno` and `si_code`.
    fn errno_and_code(&self) -> (i32, i32) {
        match self {
            GroupSigInfo::Kernel => (0, SI_KERNEL),
            GroupSigInfo::Sender(code) => (0, *code),
            GroupSigInfo::Queued(info) => match info.extra {
                SiginfoExtra::Raw(raw) => (
                    i32::from_ne_bytes([raw[4], raw[5], raw[6], raw[7]]),
                    info.code,
                ),
                _ => (0, info.code),
            },
        }
    }

    /// The `force` of `send_signal_locked`: the init process of a pid namespace
    /// gets a SIGKILL or SIGSTOP only from the kernel, or from a process that
    /// its namespace does not have, which is one of an ancestor's.
    fn forces(&self, target: u64) -> bool {
        match self {
            GroupSigInfo::Kernel => true,
            GroupSigInfo::Queued(info) if info.code == SI_KERNEL => true,
            GroupSigInfo::Sender(_) | GroupSigInfo::Queued(_) => {
                let sender = current_task_id();
                let pid = task_to_pid_raw(sender).unwrap_or(sender);
                report_pid_to(target, pid) == 0
            }
        }
    }
}

/// Send `signum` to the THREAD GROUP of `target` — Linux
/// `send_signal_locked(sig, info, p, PIDTYPE_TGID)`:
///
///   1. `prepare_signal`: group-wide stop/continue interaction, then drop the
///      signal if the group ignores it;
///   2. queue it on `signal->shared_pending` (standard signals coalesce, RT
///      signals queue);
///   3. `complete_signal`: wake one thread that does not block it.
///
/// SIGKILL is not queued: like Linux's fatal path it is added to every
/// thread's private set so the whole group dies.
///
/// Returns the shared set's queued-payload depth, or `None` when an RT queue
/// is full (the sender reports -EAGAIN).
pub(crate) fn raise_group_signal(target: u64, signum: u32, info: GroupSigInfo) -> Option<usize> {
    if signum == 0 || signum > 64 {
        return Some(0);
    }
    let what = info.errno_and_code();
    let generated = |result| {
        crate::task_events::signal_generated(target, signum, what, true, || result);
    };
    if signum == 9 {
        if signal_ignored_at_generation(target, 9, info.forces(target)) {
            generated(SignalResult::Ignored);
            return Some(0);
        }
        let pid = task_to_pid_raw(target).unwrap_or(target);
        let mut saw_target = false;
        for_each_group_member(pid, |t| {
            saw_target |= t == target;
            if t == target
                || crate::task::task_get(t).is_some_and(|task| {
                    task.state.load(Ordering::Acquire) == crate::task::TASK_RUNNING
                })
            {
                zap_thread(t);
            }
            true
        });
        // A racing registration/removal can leave the reverse index without
        // the explicit target. Preserve the old guarantee without allocating a
        // temporary Vec on this OOM-critical SIGKILL path.
        if !saw_target {
            zap_thread(target);
        }
        generated(SignalResult::Delivered);
        return Some(0);
    }
    let resumed = signal_stopcont_interaction(target, signum);
    if signal_ignored_at_generation(target, signum, info.forces(target)) {
        let _ = resumed; // the continue already woke every stopped thread
        generated(SignalResult::Ignored);
        return Some(0);
    }
    let key = shared_pending_key(target);
    let sent = send_signal(key, target, signum, info);
    let result = sent.result();
    let (depth, was_empty) = match sent {
        // `complete_signal` does not run a second time.
        Sent::Pending => {
            generated(result);
            return Some(0);
        }
        Sent::Raised {
            depth, was_empty, ..
        } => (depth, was_empty),
        Sent::Full => {
            generated(result);
            return None;
        }
    };
    group_signal_notify(target, key, was_empty);
    complete_group_signal(target, signum);
    generated(result);
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    if resumed && prefer_resumed_child_handoff(&narf_scheduler::online_cpu_set().mask()) {
        narf_scheduler::stackful::note_urgent_wake_preempt(target);
    }
    Some(depth)
}

/// Readiness bookkeeping for a shared-set raise: advance the shared set's
/// generations (each thread's view is private + shared, see
/// `signal_raise_generation`) and wake every signalfd of the group — Linux
/// `signalfd_notify` wakes `sighand->signalfd_wqh`, which the whole group
/// shares.
fn group_signal_notify(target: u64, key: u64, was_empty: bool) {
    if was_empty {
        signal_bits_update_or_init(&SIGNAL_READABLE_GEN, key, |generation| {
            *generation = generation.wrapping_add(1);
        });
    }
    signal_bits_update_or_init(&SIGNAL_RAISE_GEN, key, |generation| {
        *generation = generation.wrapping_add(1);
    });
    group_signalfd_notify(target);
}

/// `signalfd_notify` for a signal to `target`'s process. Never allocates.
fn group_signalfd_notify(target: u64) {
    // Nothing to wake while no signalfd exists.
    if !crate::io_mux::signalfds_armed() {
        return;
    }
    let pid = task_to_pid_raw(target).unwrap_or(target);
    let mut saw_target = false;
    for_each_group_member(pid, |t| {
        saw_target |= t == target;
        crate::io_mux::wake_signalfds(t);
        true
    });
    if !saw_target {
        crate::io_mux::wake_signalfds(target);
    }
}

/// `si_code` of a user-generated signal (`include/uapi/asm-generic/siginfo.h`).
pub(crate) const SI_USER: i32 = 0;
/// `si_code` of a signal that the kernel sends on its own account.
pub(crate) const SI_KERNEL: i32 = 0x80;
/// `si_code` of a `tkill(2)`/`tgkill(2)` signal. Linux `do_tkill` builds its
/// siginfo with `prepare_kill_siginfo(sig, &info, PIDTYPE_PID)`, which picks
/// SI_TKILL for a thread-directed send and SI_USER for `kill(2)`'s
/// `PIDTYPE_TGID`. glibc depends on the difference: `sighandler_setxid` and
/// `sigcancel_handler` ignore SIGSETXID/SIGCANCEL whose `si_code` is not
/// SI_TKILL, so reporting SI_USER hung every set*id() of a multithreaded glibc
/// process (the caller waits for each thread to acknowledge) and silently
/// dropped pthread_cancel.
pub(crate) const SI_TKILL: i32 = -6;

/// `do_send_specific` of `tkill(2)`/`tgkill(2)`, for the thread it found: check
/// the permission, and send `signum` with `SI_TKILL` and the sender's pid. The
/// null signal is only checked.
pub(crate) fn tkill_thread(task: u64, signum: u32) -> Result<(), i64> {
    check_kill_permission(current_task_id(), signum, task)?;
    match raise_thread_signal(task, signum, GroupSigInfo::Sender(SI_TKILL)) {
        Some(_) => Ok(()),
        None => Err(EAGAIN),
    }
}

/// Apply Linux's stop/continue pending-set cancellation and enqueue `signum`
/// in one update under the signal-pending shard lock.
#[inline]
fn set_pending_signal_bit(slot: &mut u64, signum: u32) {
    match signum {
        18 => *slot &= !(0b1111u64 << 18), // SIGCONT discards pending stops.
        19..=22 => *slot &= !sig_bit(18),  // A stop discards pending SIGCONT.
        _ => {}
    }
    *slot |= sig_bit(signum);
}

/// The post-bit-set bookkeeping every raise path performs: bump the
/// readable-edge generation (only on the empty→non-empty transition, which
/// also feeds the signalfd EPOLLET token), bump the per-raise generation
/// (every raise, so a poll/epoll parked on a signalfd sees a second signal
/// arrive while a first is still pending), and wake a parked task so an
/// asynchronously raised signal (e.g. SIGALRM) is taken promptly rather than
/// on the ~10 ms lost-wake backstop. Factored out so the atomic sigqueue send
/// path ([`PendingQueue::send`]) can set the pending bit UNDER the
/// sigqueue bucket lock and then run this notify OUTSIDE that lock (wakes and
/// generation shards must not nest beneath it).
fn signal_raise_notify(task: u64, signum: u32, was_empty: bool) {
    if was_empty {
        signal_bits_update_or_init(&SIGNAL_READABLE_GEN, task, |generation| {
            *generation = generation.wrapping_add(1);
        });
    }
    signal_bits_update_or_init(&SIGNAL_RAISE_GEN, task, |generation| {
        *generation = generation.wrapping_add(1);
    });
    // Fire any signalfd's readiness wait-queue (Linux wakes the signalfd wait
    // queue on delivery) so an EPOLLET consumer re-fires on a drain→re-raise
    // refill; the fd's poll_readiness still gates delivery on its mask.
    crate::io_mux::wake_signalfds(task);
    // `complete_signal` on a thread-directed send: only a thread that
    // `wants_signal` gets `signal_wake_up`, which interrupts its sleep. One
    // that blocks the signal just has it queued — the wake still fires (its
    // park re-checks; a sigwait/signalfd may want it) but must not cut a
    // timed sleep short.
    signal_wake_up(task, wants_signal(task, signum));
    // `signal_wake_up` -> `kick_process`: a target running user code on
    // another CPU must pass through a kernel exit to take the signal now.
    narf_scheduler::kick_task(task);
}

/// Deliver `signum` to every task in process group `pgrp` (job-control
/// terminal signals: ^C/^\/^Z → SIGINT/SIGQUIT/SIGTSTP go to the whole
/// foreground group, not just one process). Members are the tasks mapped
/// to `pgrp` in `PGID_TABLE` plus the group leader (`pid == pgrp`) when it
/// has no divergent mapping. Returns true if at least one task was
/// targeted. Syscall context only (allocates).
pub fn deliver_signal_to_pgrp(pgrp: u64, signum: u32) -> bool {
    if pgrp == 0 || signum > 64 {
        return false;
    }
    let (send, mut processes) = GroupSend::begin(|_| pgrp_processes(pgrp));
    let mut next = 0;
    while let Some(&(process, member)) = processes.get(next) {
        next += 1;
        let _ = raise_group_signal(member, signum, GroupSigInfo::Kernel);
        processes.extend(send.sent(process, signum).into_iter().map(|c| (c, c)));
    }
    next != 0
}

/// `__kill_pgrp_info` for `kill(-pgid)`/`kill(0)`: like
/// [`deliver_signal_to_pgrp`], but to those processes that the caller may
/// signal, and the siginfo names it (`SI_USER`).
///
/// "If group_send_sig_info() succeeds at least once ret becomes 0 and after that
/// the code below has no effect. Otherwise we return the last err or -ESRCH if
/// this process group is empty."
pub(crate) fn kill_pgrp_user(pgrp: u64, signum: u32) -> Result<(), i64> {
    kill_pgrp_info(pgrp, signum, None)
}

/// [`kill_pgrp_user`] with the siginfo that the caller brought, if any.
fn kill_pgrp_info(pgrp: u64, signum: u32, info: Option<ImportedSiginfo>) -> Result<(), i64> {
    let sender = current_task_id();
    let mut result = Err(ESRCH);
    let (send, mut processes) = GroupSend::begin(|_| pgrp_processes(pgrp));
    let mut next = 0;
    while let Some(&(process, member)) = processes.get(next) {
        next += 1;
        let sent = check_kill_permission(sender, signum, process).and_then(|()| {
            let info = match info {
                Some(info) => imported_for(member, signum, info),
                None => GroupSigInfo::Sender(SI_USER),
            };
            // It queues nothing for the null signal.
            raise_group_signal(member, signum, info)
                .map(|_| ())
                .ok_or(EAGAIN)
        });
        if sent.is_ok() {
            // Children that the process made after the list was taken.
            processes.extend(send.sent(process, signum).into_iter().map(|c| (c, c)));
        }
        if result.is_err() {
            result = sent;
        }
    }
    result
}

/// Every process in the group once, however many of its threads the membership
/// table lists: its leader, and the first of those.
fn pgrp_processes(pgrp: u64) -> alloc::vec::Vec<(u64, u64)> {
    let mut processes: alloc::vec::Vec<(u64, u64)> = alloc::vec::Vec::new();
    for member in pgrp_task_snapshot(pgrp) {
        let leader = process_state_key(member);
        if !processes.iter().any(|&(seen, _)| seen == leader) {
            processes.push((leader, member));
        }
    }
    processes
}

/// Snapshot the live members of an internal process-group id. SIGIO's
/// deferred readiness callback uses the same membership walk as kill(2), so a
/// task that joins or leaves after F_SETOWN is reflected at delivery time.
pub(crate) fn pgrp_task_snapshot(pgrp: u64) -> alloc::vec::Vec<u64> {
    if pgrp == 0 {
        return alloc::vec::Vec::new();
    }
    // As many as a program makes.
    let mut targets: alloc::vec::Vec<u64> = narf_lib::sync::snapshot_pre_reserved(
        || PGID_TABLE.lock(),
        |table| {
            let groups = table.iter().flat_map(|rows| rows.values());
            groups.filter(|of| **of == pgrp).count()
        },
        |table, targets| {
            let rows = table.iter().flatten();
            targets.extend(rows.filter(|(_, of)| **of == pgrp).map(|(task, _)| *task));
        },
    );
    // The leader (pid == pgrp) defaults to pgid == pid when unmapped;
    // include it unless it was explicitly moved to another group.
    if !targets.contains(&pgrp) && read_pgid(pgrp) == pgrp {
        // `read_pgid` defaults an arbitrary number to itself, so require an
        // actual task/mapping (or the currently-running harness task) before
        // treating that number as a group leader.
        if crate::task::task_get(pgrp).is_some()
            || task_to_pid_raw(pgrp).is_some()
            || pgrp == current_task_id()
        {
            targets.push(pgrp);
        }
    }
    targets
}

/// Queue one Linux SIGIO notification in task context.
///
/// A configured signal carries the SIGPOLL union: `si_code` is POLL_IN/etc
/// (or SI_SIGIO when that would be ambiguous), with explicit `si_band` and
/// `si_fd` metadata. The signal-frame builder recognizes that shape below.
/// With F_SETSIG left at zero Linux sends ordinary SI_KERNEL SIGIO instead.
/// If a realtime queue is full Linux falls back to that plain SIGIO; preserve
/// the guarantee and its siginfo provenance here.
///
/// `group` selects Linux `send_sigio_to_task`'s `type`: false for an
/// `F_OWNER_TID` owner (the thread's private set, `PIDTYPE_PID`), true for a
/// process or process-group owner (each process's shared set).
pub(crate) fn raise_sigio_pending(
    task: u64,
    configured_signal: u32,
    poll_code: i32,
    poll_band: u32,
    fd: i32,
    group: bool,
) {
    const SIGIO: u32 = 29;
    const SI_SIGIO: i32 = -5;
    let send = |signum, info| {
        if group {
            raise_group_signal(task, signum, info)
        } else {
            raise_thread_signal(task, signum, info)
        }
    };
    if configured_signal != 0 {
        // Linux cannot expose POLL_IN..POLL_HUP as positive si_codes on signals
        // that define their own positive code namespace: the values would be
        // ambiguous (for example POLL_IN == CLD_EXITED). fs/fcntl.c therefore
        // reports SI_SIGIO while retaining the SIGPOLL si_band/si_fd union.
        let signal_has_specific_codes =
            matches!(configured_signal, 4 | 5 | 7 | 8 | 11 | 17 | 29 | 31);
        let si_code = if configured_signal != SIGIO && signal_has_specific_codes {
            SI_SIGIO
        } else {
            poll_code
        };
        let info = GroupSigInfo::Queued(QueuedSiginfo::sigpoll(si_code, fd, poll_band));
        if send(configured_signal, info).is_some() {
            return;
        }
    }
    // F_SETSIG 0, or the realtime queue is full: `do_send_sig_info(SIGIO,
    // SEND_SIG_PRIV)`.
    let _ = send(SIGIO, GroupSigInfo::Kernel);
}

/// Why a process may not go on with its controlling terminal while another
/// process group has the foreground ([`tty_check_change`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TtyDenied {
    /// The call fails with this errno.
    Errno(i64),
    /// `-ERESTARTSYS`: its group was sent the signal, whose default is to stop.
    /// The call is made again when the group continues.
    Stopped,
}

impl TtyDenied {
    /// End the syscall with it.
    fn finish(self, ctx: &mut dyn TrapContext) {
        match self {
            TtyDenied::Errno(errno) => ctx.set_return(errno_ret(errno)),
            TtyDenied::Stopped => {
                restart_interrupted_syscall(ctx, crate::user_task::SYSCALL_RESTART_SYS);
            }
        }
    }
}

/// `__tty_check_change`: `task` is about to use the tty `tty_id` in a way that
/// is the foreground process group's, which is `fg`. If the tty is its
/// controlling terminal and its own group is another, the group gets `signum`:
/// SIGTTIN for a read, SIGTTOU for a change.
///
/// A caller that blocks or ignores SIGTTOU goes on. A read that SIGTTIN cannot
/// stop is `-EIO`, and so is either for an orphaned group, which nobody could
/// continue.
#[inline(never)]
fn tty_check_change(task: u64, tty_id: u32, fg: u64, signum: u32) -> Result<(), TtyDenied> {
    let caller_pgrp = read_pgid(task);
    // 0 for `fg`: no job control on this tty.
    if fg == 0 || caller_pgrp == 0 || caller_pgrp == fg {
        return Ok(());
    }
    let is_ctty = if narf_filesystem::is_console_tty_id(tty_id) {
        console_is_ctty(task, tty_id)
    } else {
        task_ctty(task) == Some(tty_id)
    };
    if !is_ctty {
        return Ok(());
    }
    // The console that a process was born with is no session's, so it has no
    // group that a shell would continue: only its readers take turns.
    let acquired = ctty_for(process_state_key(task)).is_some();
    if signum == SIGTTOU && !acquired {
        return Ok(());
    }
    let blocked = signal_mask_of(task) & sig_bit(signum) != 0;
    let ignored = sigaction_lookup_full(task, signum as usize).is_some_and(|sa| sa.handler == 1);
    if blocked || ignored {
        return if signum == SIGTTIN {
            Err(TtyDenied::Errno(EIO))
        } else {
            Ok(())
        };
    }
    let orphaned = is_current_pgrp_orphaned();
    if orphaned && acquired {
        return Err(TtyDenied::Errno(EIO));
    }
    deliver_signal_to_pgrp(caller_pgrp, signum);
    // The signal does not stop an orphaned group, so the call would be made
    // again at once.
    Err(if orphaned {
        TtyDenied::Errno(EINTR)
    } else {
        TtyDenied::Stopped
    })
}

const SIGTTIN: u32 = 21;
const SIGTTOU: u32 = 22;

/// `job_control`: what [`tty_check_change`] says to a read of `ops`, for a file
/// that is a tty. Its identity and foreground group are read from the open file
/// that the caller has resolved, not from the descriptor again.
fn tty_job_control(task: u64, ops: &dyn narf_filesystem::FileOps) -> Result<(), TtyDenied> {
    match ops.tty_id() {
        Some(tty_id) => tty_check_change(task, tty_id, ops.tty_fg_pgrp().unwrap_or(0), SIGTTIN),
        None => Ok(()),
    }
}

/// `n_tty_write`'s `if (L_TOSTOP(tty)) tty_check_change(tty)`: what
/// [`tty_check_change`] says to a write to `ops`, for a tty with `TOSTOP` set.
fn tty_tostop_control(task: u64, ops: &dyn narf_filesystem::FileOps) -> Result<(), TtyDenied> {
    match ops.tty_id() {
        Some(tty_id) if ops.tty_tostop() => {
            tty_check_change(task, tty_id, ops.tty_fg_pgrp().unwrap_or(0), SIGTTOU)
        }
        _ => Ok(()),
    }
}

/// Pre-create `task`'s `SIGNAL_PENDING` entry (bits = 0) so a later
/// IRQ-context raise can be alloc-free. Called from syscall context
/// (e.g. arming an interval timer), where allocation is allowed. No-op
/// if the entry already exists or the table is uninitialised.
pub fn ensure_signal_pending_slot(task: u64) {
    let _ = pending_signal_bits_update(task, |_| {});
    // Process-directed timer signals (ITIMER_*, SIGEV_SIGNAL) are raised on the
    // group's shared set from IRQ context: seed those rows too.
    let shared = shared_pending_key(task);
    let queue = PendingQueue::lock(shared);
    // SIGALRM, SIGVTALRM and SIGPROF of the interval timers.
    for signum in [14, 26, 27] {
        queue.reserve_bare(signum);
    }
    drop(queue);
    let _ = pending_signal_bits_update(shared, |_| {});
    let _ = signal_bits_update(&SIGNAL_READABLE_GEN, shared, |_| {});
    let _ = signal_bits_update(&SIGNAL_RAISE_GEN, shared, |_| {});
    // The IRQ raise advances readability on the first pending signal. Seed
    // that row here too so the IRQ path never allocates.
    let _ = signal_bits_update(&SIGNAL_READABLE_GEN, task, |_| {});
    // Same for the raise generation the signalfd park guard reads.
    let _ = signal_bits_update(&SIGNAL_RAISE_GEN, task, |_| {});
}

/// Alloc-free, IRQ-safe process-directed raise: `send_signal_locked(sig,
/// SEND_SIG_PRIV, p, PIDTYPE_TGID)` from a timer interrupt (ITIMER_VIRTUAL's
/// SIGVTALRM and ITIMER_PROF's SIGPROF). Sets the bit in the group's pre-seeded
/// shared set (see `ensure_signal_pending_slot`) and wakes one thread that wants
/// it (`complete_signal`). Returns false if the shared row was never seeded.
pub fn raise_group_signal_irq(task: u64, signum: u32) -> bool {
    if signum == 0 || signum > 64 {
        return false;
    }
    let key = shared_pending_key(task);
    let raised = PendingQueue::lock(key).raise_bare(signum, || crate::cred::ucounts_irq(task));
    let Some((was_empty, was_set)) = raised else {
        return false;
    };
    irq_signal_notify(task, key, false, signum, was_empty);
    crate::task_events::signal_generated(task, signum, (0, SI_KERNEL), true, || {
        if signal_ignored_at_generation(task, signum, true) {
            SignalResult::Ignored
        } else if was_set {
            SignalResult::AlreadyPending
        } else {
            SignalResult::Delivered
        }
    });
    true
}

/// What follows a raise of `signum` in set `key` from a timer interrupt, with
/// no lock held: [`signal_raise_notify`] or, for a signal to `target`'s
/// process, [`group_signal_notify`] and [`complete_group_signal`]. Only rows
/// that [`ensure_signal_pending_slot`] made are updated, so that nothing is
/// allocated.
pub(crate) fn irq_signal_notify(
    target: u64,
    key: u64,
    thread_directed: bool,
    signum: u32,
    was_empty: bool,
) {
    if was_empty {
        let _ = signal_bits_update_existing(&SIGNAL_READABLE_GEN, key, |generation| {
            *generation = generation.wrapping_add(1);
        });
    }
    let _ = signal_bits_update_existing(&SIGNAL_RAISE_GEN, key, |generation| {
        *generation = generation.wrapping_add(1);
    });
    if thread_directed {
        crate::io_mux::wake_signalfds(target);
        signal_wake_up(target, wants_signal(target, signum));
        narf_scheduler::kick_task(target);
        if signum == 9 {
            crate::jobctl::killed(target);
        }
    } else {
        group_signalfd_notify(target);
        complete_group_signal(target, signum);
    }
}

/// The thread whose mask and dispositions count for a POSIX timer's signal to
/// `leader`'s process, and which is woken first: the interrupted one if it is
/// the process's, as in Linux. The leader may have exited, and its tables with
/// it. Safe in a timer interrupt.
pub(crate) fn posixtimer_get_target(leader: u64) -> u64 {
    let current = current_task_id();
    if current != 0 && process_state_key(current) == leader {
        return current;
    }
    let running = |t: u64| {
        crate::task::with_task_ref(t, |task| {
            task.state.load(Ordering::Acquire) == crate::task::TASK_RUNNING
        })
        .unwrap_or(false)
    };
    let mut thread = leader;
    if !running(leader) {
        for_each_group_member(task_to_pid_raw(leader).unwrap_or(leader), |t| {
            let found = running(t);
            if found {
                thread = t;
            }
            !found
        });
    }
    thread
}

/// Timer-tick hook, called from the arch timer ISR whichever mode it
/// interrupted. Runs what waits for the CPU-time clocks of the current task
/// and its process: ITIMER_VIRTUAL (SIGVTALRM), ITIMER_PROF (SIGPROF), POSIX
/// timers and `clock_nanosleep`. Alloc-free; one atomic load while nobody uses
/// any. ITIMER_REAL and the other POSIX timers are hrtimers and raise their
/// own signals from their expiry callbacks.
///
/// Nothing else may sample them, as in Linux (`run_posix_cpu_timers`): one
/// signal a tick is what bounds a timer with a period shorter than the work
/// its signal makes. A check on the way out of every syscall found such a
/// timer expired again on return from its own handler, and the interrupted
/// program never ran.
pub fn timer_tick_raise_due_signals() {
    crate::posix_timer::cpu_timer_tick();
}

/// The freezer's freeze point for a task interrupted in user mode: Linux's
/// exit-to-user path, where the freezer's fake signal reaches `get_signal`
/// and `try_to_freeze`. Each arch's IRQ tail calls this on a user-mode timer
/// tick, after EOI, interrupt accounting (and on aarch64 the RCU IRQ section)
/// and the tick's own preemption, on the task's own kernel stack: the state a
/// preemption switches from. [`refrigerator`](crate::user_task::refrigerator)
/// parks the task there until the thaw, and the tail then returns to the
/// interrupted instruction. One atomic load outside a freeze.
///
/// Own-stack model only. The legacy model's tick yield
/// ([`timer_preempt_user_task`]) returns the task to the executor, whose
/// poll gate freezes it.
pub fn freeze_on_user_tick() {
    if !narf_power::freezer::freezing() || !narf_scheduler::stackful::user_own_stack_enabled() {
        return;
    }
    if let Some(uctx) = crate::user_task::current_user_task() {
        crate::user_task::refrigerator(uctx);
    }
}

/// Preemptive time-slice: hand a CPU-bound user task back to the
/// cooperative executor from the timer ISR so sibling tasks make
/// progress instead of being monopolized. Mirrors `sys_yield`'s
/// polling-executor path exactly — save the interrupted register state
/// into the task's `UserTaskCtx` and longjmp to the executor via the
/// yield hook — but driven by the timer instead of an explicit syscall.
///
/// Why this is enough (no executor changes needed): a parked user task's
/// sleep is *self-driven* — its `poll` re-checks `sleep_deadline_ns`,
/// `wake_by_ref`s, and returns `Pending`, so it's re-polled every round.
/// Without preemption a CPU-bound sibling never returns from its own
/// `poll` (no syscall, no yield), so the executor never completes the
/// round and never re-polls the sleeper. Yielding here lets the round
/// finish, the sleeper's deadline fire on time, and other runnable tasks
/// run.
///
/// Does NOT return when it preempts (the yield hook longjmps; the task
/// resumes later via `enter_user_mode_resume`). Returns normally — a
/// no-op — when no polling executor is wired or no user task is current
/// (e.g. the in-kernel test harness), so those contexts are unaffected.
///
/// The caller MUST gate on returning-to-user (CPL=3): a task interrupted
/// inside a syscall is at CPL=0 and must not be yanked mid-kernel.
pub fn timer_preempt_user_task(ctx: &mut dyn TrapContext) {
    // Only hand a CPU-bound task back to the cooperative executor if something
    // else actually needs the CPU. With a 1000 Hz tick, yielding on EVERY tick
    // made a task that never parks spend almost all its wall-clock in the
    // yield -> executor-round -> resume cycle (measured ~25-94x slower than
    // native). When nothing else is runnable that round-trip just resumes the
    // same task, so skip it and let the task keep running; it still takes the
    // timer IRQ each tick (signal delivery, the alarm SIGALRM that stops it,
    // wheel arming), so fairness/liveness are preserved the moment any peer
    // wakes. Voluntary yields (syscall/park) don't come through here.
    // A freeze needs this task at its next freeze point (the park the
    // yield below enters) even when nothing else wants the CPU.
    if !narf_scheduler::has_other_runnable_work(current_task_id())
        && !narf_power::freezer::freezing()
    {
        return;
    }
    if let (Some(uctx), Some(hook)) = (
        crate::user_task::current_user_task(),
        crate::user_task::yield_hook(),
    ) {
        // SAFETY: identical contract to sys_yield's hook path — `uctx` is
        // the live per-task `UserTaskCtx` published by the executor before
        // it entered user mode; we save the interrupted CPU state into
        // `uc.state` and hand the task back to the executor via the yield
        // hook, which longjmps to the executor's `setjmp` and does not
        // return. The timer ISR has already EOI'd and exited the trap
        // handler frame, so abandoning the IRQ frame here is clean (same
        // as sys_yield abandoning its syscall frame).
        unsafe {
            let uc = &*uctx;
            ctx.save_user_state(uc.state.get() as *mut u8);
            *uc.exit_reason.get() = crate::user_task::EXIT_REASON_YIELDED;
            if narf_scheduler::stackful::user_own_stack_enabled() {
                own_stack_block(ctx);
                return;
            }
            hook(uctx);
        }
        // unreachable when preempted
    }
}

/// Clear the pending bit for `signum` on `task`. Used by signalfd
/// after delivering the signal through the fd path.
pub fn clear_signal_pending(task: u64, signum: u32) {
    if signum > 64 {
        return;
    }
    let _ = pending_signal_bits_update_existing(task, |slot| {
        *slot &= !(sig_bit(signum));
    });
}

/// Diagnostic: peek the block mask for `task`.
pub fn signal_mask_of(task: u64) -> u64 {
    signal_bits_get(&SIGNAL_MASK, task)
}

pub(crate) fn set_signal_mask_for_task(task: u64, mask: u64) -> u64 {
    // SIGKILL/SIGSTOP can never be blocked, whichever install path the
    // mask arrives through (sigsuspend / ppoll / epoll_pwait / sigreturn
    // restore all funnel here) — same strip sys_sigprocmask applies.
    let old = signal_bits_update_or_init(&SIGNAL_MASK, task, |slot| {
        let old = *slot;
        *slot = mask & !UNBLOCKABLE_MASK;
        old
    });
    note_mask_change(task, old, mask & !UNBLOCKABLE_MASK);
    old
}

/// Send `signum` to the single process named by outer pid `pid`.
/// Resolves the group leader; if the leader is already a zombie the
/// signal still "succeeds" (Linux: signalling a zombie is a no-op
/// success), and if the leader tid is dead but live CLONE_THREAD
/// siblings remain, one of them takes delivery. A fatal SIGKILL fans
/// out to every live thread in the group (Linux group-kill).
/// Returns false when no such process exists (→ ESRCH).
///
/// Whoever sends it has the permission: the kernel, or a caller that
/// [`check_kill_permission`] let through.
fn kill_process(pid: u64, signum: u32, info: GroupSigInfo) -> bool {
    send_to_process(pid, signum, info) != Err(ESRCH)
}

/// [`kill_process`] for a sender that has to hear that the target's signal
/// queue is full: `EAGAIN`, or `ESRCH` without such a process.
fn send_to_process(pid: u64, signum: u32, info: GroupSigInfo) -> Result<(), i64> {
    let leader_tid = pid_to_task_raw(pid).ok_or(ESRCH)?;
    let leader = crate::task::task_get(leader_tid).ok_or(ESRCH)?;
    let leader_state = leader.state.load(Ordering::Acquire);
    // `kill_pid_info` -> `group_send_sig_info(..., PIDTYPE_TGID)`: the signal
    // goes to the thread GROUP's shared pending set, addressed through a live
    // member (the leader, or any live thread once the leader has exited).
    let target = if leader_state == crate::task::TASK_RUNNING {
        Some(leader_tid)
    } else {
        thread_group_members(pid).into_iter().find(|&tid| {
            crate::task::task_get(tid)
                .is_some_and(|task| task.state.load(Ordering::Acquire) == crate::task::TASK_RUNNING)
        })
    };
    let Some(target) = target else {
        // Signalling a zombie is a no-op success; anything else is gone.
        return if leader_state == crate::task::TASK_ZOMBIE {
            Ok(())
        } else {
            Err(ESRCH)
        };
    };
    raise_group_signal(target, signum, info)
        .map(|_| ())
        .ok_or(EAGAIN)
}

/// Instead of a pidfd: the calling thread.
const PIDFD_SELF_THREAD: i32 = -10000;

/// `pid_task(pidfd_pid(file), PIDTYPE_PID)`: the task of a pidfd, until it is
/// reaped. Its number may be in use again after that, and the pidfd stays with
/// the old one.
pub(crate) fn pidfd_task(state: &crate::pidfd::PidFdState) -> Option<u64> {
    // 0 until clone has a task for the pidfd that it returns.
    let minted_for = state.tid.load(Ordering::Acquire);
    pid_to_task_raw(state.pid)
        .or_else(|| linux_tid_to_task_raw(state.pid))
        .filter(|&task| minted_for == 0 || minted_for == task)
        .filter(|&task| task == current_task_id() || crate::task::task_get(task).is_some())
}

/// What a pidfd argument names: a `struct pid` and the kind of pidfd.
pub(crate) struct PidfdTarget {
    /// [`pidfd_task`].
    pub task: Option<u64>,
    /// The scheduler id that the task has or had. Unlike its number it is never
    /// given to another one, and a process group is named by it.
    pub leader_key: u64,
    /// `PIDFD_THREAD`, or `PIDFD_SELF_THREAD`.
    pub thread: bool,
}

/// The pidfd `pidfd` of `caller`, with the two that stand for the caller itself:
/// `PIDFD_SELF_THREAD` and `PIDFD_SELF_THREAD_GROUP`. `EBADF` for what is none.
pub(crate) fn pidfd_target(caller: u64, pidfd: i32) -> Result<PidfdTarget, i64> {
    const PIDFD_SELF_THREAD_GROUP: i32 = -10001;
    let own = |task: u64, thread| PidfdTarget {
        task: Some(task),
        leader_key: task,
        thread,
    };
    match pidfd {
        PIDFD_SELF_THREAD => return Ok(own(caller, true)),
        PIDFD_SELF_THREAD_GROUP => return Ok(own(process_state_key(caller), false)),
        _ => {}
    }
    let (state, flags) = fd::with_table(caller, |table| {
        let state = crate::pidfd::state_of(&*table.get(pidfd as u32)?.ops)?;
        Some((state, table.status_flags(pidfd as u32)?))
    })
    .flatten()
    .ok_or(EBADF)?;
    let task = pidfd_task(&state);
    Ok(PidfdTarget {
        task,
        leader_key: task.unwrap_or_else(|| state.tid.load(Ordering::Acquire)),
        thread: flags & crate::pidfd::PIDFD_THREAD != 0,
    })
}

/// `pidfd_get_task`: the process that a pidfd names. One for a thread that does
/// not lead its process names none, `ESRCH`, as one whose process is gone.
pub(crate) fn pidfd_get_task(caller: u64, pidfd: i32) -> Result<u64, i64> {
    let target = pidfd_target(caller, pidfd)?;
    target
        .task
        .filter(|&task| pidfd == PIDFD_SELF_THREAD || process_state_key(task) == task)
        .ok_or(ESRCH)
}

/// `group_send_sig_info` of `kill(2)`: send `signum` to the process of the
/// thread `task`, if the caller may. The null signal is only checked.
pub(crate) fn kill_process_of(task: u64, signum: u32) -> Result<(), i64> {
    check_kill_permission(current_task_id(), signum, task)?;
    let pid = task_to_pid_raw(task).unwrap_or(task);
    if signum == 0 || kill_process(pid, signum, GroupSigInfo::Sender(SI_USER)) {
        Ok(())
    } else {
        Err(ESRCH)
    }
}

/// `CAP_KILL`: the permission to signal any process.
pub(crate) const CAP_KILL: u32 = 5;

const SIGCONT: u32 = 18;

/// `check_kill_permission`: may a program send `signum` to the thread `target`?
///
/// `sender` is the task that sends it. A signal from the kernel itself
/// (`SEND_SIG_PRIV`) needs no permission and does not come here. The number is
/// looked at only now, so that a target which does not exist is -ESRCH before a
/// bad number is -EINVAL.
pub(crate) fn check_kill_permission(sender: u64, signum: u32, target: u64) -> Result<(), i64> {
    if signum > 64 {
        return Err(EINVAL);
    }
    if same_thread_group(sender, target) {
        return Ok(());
    }
    if kill_ok_by_cred(sender, target) {
        // `security_task_kill`.
        return crate::landlock::may_signal(sender, target);
    }
    // A shell continues the jobs of its session, whoever they run as.
    let session = |task| read_sid(process_state_key(task));
    if signum == SIGCONT && session(sender) == session(target) {
        return crate::landlock::may_signal(sender, target);
    }
    // One that was released meanwhile has no credentials to compare.
    if !signal_target_exists(target) {
        return Err(ESRCH);
    }
    Err(EPERM)
}

/// The effective user of `target` does not count: who starts a set-user-ID
/// program may still signal it, and whom it acts for may not.
fn kill_ok_by_cred(sender: u64, target: u64) -> bool {
    let (sender_ids, ids) = (read_uidgid(sender), read_uidgid(target));
    let owns = |uid| uid == ids.suid || uid == ids.uid;
    owns(sender_ids.euid) || owns(sender_ids.uid) || task_capable_over(sender, target, CAP_KILL)
}

/// Does a signal target tid exist? A live task satisfies at least one
/// of: the refcounted registry (real spawned tasks), the tid→pid map
/// (also true for real tasks and for boot-init tasks that predate the
/// registry), or being the caller itself (self is always alive). A
/// truly unknown tid satisfies none → the caller gets ESRCH, instead
/// of the old behaviour of setting a pending bit on a phantom key.
fn signal_target_exists(tid: u64) -> bool {
    if crate::task::task_get(tid).is_some() || tid == current_task_id() {
        return true;
    }
    TASK_TO_PID[pid_task_shard(tid)]
        .map
        .lock()
        .as_ref()
        .is_some_and(|m| m.contains_key(&tid))
}

/// Linux `find_task_by_vpid(nr)`: the task — a CLONE_THREAD sibling's tid as
/// well as a thread-group leader's pid — that `nr` names in `caller`'s PID
/// namespace, or `None` (the handler's -ESRCH). `nr` is a `pid_t`; 0 and
/// negative values name no task (`find_vpid(0)` is NULL), so callers that give
/// 0 a meaning (`current`) must handle it before calling. Syscalls that accept
/// only a thread-group id (`kill`'s group, `pidfd_open` without
/// `PIDFD_THREAD`, `wait*`) must not use this.
///
/// Only the Linux number spaces are consulted — the caller's own gettid
/// value, then the tid and pid registries. A number that names neither is
/// unused as far as userspace can tell, even when it happens to equal a live
/// scheduler TaskId: TaskIds are private and must never be accepted here.
pub(crate) fn find_task_by_vpid(caller: u64, nr: i32) -> Option<u64> {
    if nr <= 0 {
        return None;
    }
    let nr = nr as u64;
    if nr == linux_tid_for_task(caller) {
        return Some(caller);
    }
    let outer = accept_pid_from(caller, nr)?;
    let task = linux_tid_to_task_raw(outer).or_else(|| pid_to_task_raw(outer))?;
    (task == caller || crate::task::task_get(task).is_some()).then_some(task)
}

/// Linux `same_thread_group(a, b)`: both tasks belong to one thread group.
pub(crate) fn same_thread_group(a: u64, b: u64) -> bool {
    a == b || process_state_key(a) == process_state_key(b)
}

/// Linux-visible gettid(2) value for `task`. A thread-group leader reports
/// its process ID (translated into its own PID namespace); a CLONE_THREAD
/// sibling reports its distinct scheduler-derived TID.
pub(crate) fn linux_tid_for_task(task: u64) -> u64 {
    tid_seen_by(task, task)
}

/// `task_pid_nr_ns(task, observer's namespace)`: the tid of `task` as `observer`
/// sees it.
pub(crate) fn tid_seen_by(observer: u64, task: u64) -> u64 {
    if let Some(tid) = task_to_linux_tid_raw(task) {
        return report_pid_to(observer, tid);
    }
    match task_to_pid_raw(task) {
        Some(pid) if pid_to_task_raw(pid) == Some(task) => report_pid_to(observer, pid),
        _ => task,
    }
}

/// Linux's in-kernel siginfo representation is 48 bytes on both architectures
/// NARF supports. `copy_siginfo_from_user()` imports this whole fixed prefix,
/// even though queued-signal delivery currently consumes only the fields below.
const KERNEL_SIGINFO_SIZE: usize = 48;

#[derive(Copy, Clone)]
struct ImportedSiginfo {
    signo: u32,
    code: i32,
    pid: u32,
    uid: u32,
    value: u64,
}

/// Import a user `siginfo_t` without changing signal state.
///
/// Keeping copy and enqueue separate is load-bearing: Linux performs the user
/// copy before most argument/target validation, and a failed copy must return
/// `EFAULT` without making a pending bit or payload visible. The rt_sigqueueinfo
/// wrappers overwrite `si_signo` with their syscall argument after this copy;
/// pidfd_send_signal instead compares the imported value with that argument.
fn import_queued_siginfo(info_ptr: u64) -> Result<ImportedSiginfo, u64> {
    let mut b = [0u8; KERNEL_SIGINFO_SIZE];
    // SAFETY: copy_from_user validates the complete fixed-size user range and
    // SMAP/fault-brackets the read. NULL and unreadable pointers become EFAULT.
    unsafe { copy_from_user(&mut b, info_ptr) }?;
    Ok(ImportedSiginfo {
        signo: u32::from_ne_bytes(b[0..4].try_into().unwrap()),
        code: i32::from_ne_bytes(b[8..12].try_into().unwrap()),
        // si_pid (offset 16 in the rt union) — musl/glibc `sigqueue` fill
        // getpid() here, and consumers reply to it.
        pid: u32::from_ne_bytes(b[16..20].try_into().unwrap()),
        uid: u32::from_ne_bytes(b[20..24].try_into().unwrap()),
        value: u64::from_ne_bytes(b[24..32].try_into().unwrap()),
    })
}

/// Deliver an imported siginfo (rt_tgsigqueueinfo, or pidfd_send_signal on a
/// thread) to the thread `target`. Returns the post-enqueue queue depth for
/// sender back-pressure, or `None` if there was no room for a realtime signal
/// (-EAGAIN; nothing was sent).
fn sigqueue_deliver_imported(target: u64, sig: u32, info: ImportedSiginfo) -> Option<usize> {
    raise_thread_signal(target, sig, imported_for(target, sig, info))
}

/// `info` of the running task as the thread `target` is to see it
/// (`send_signal_locked`): the user id is the sender's word, in the sender's
/// namespace, and a sender that `target`'s pid namespace does not have has no
/// pid there.
fn imported_for(target: u64, sig: u32, info: ImportedSiginfo) -> GroupSigInfo {
    let mut to = QueuedSiginfo::generic(info.code, info.value, info.pid);
    if crate::syscall::siginfo_layout(sig, info.code).has_ids() {
        let sender = current_task_id();
        let uid = uid_from_user(sender, info.uid).unwrap_or(u32::MAX);
        to.uid = uid_to_user(target, uid);
        let pid = task_to_pid_raw(sender).unwrap_or(sender);
        if report_pid_to(target, pid) == 0 {
            to.pid = 0;
        }
    } else {
        to.uid = info.uid;
    }
    GroupSigInfo::Queued(to)
}

/// Process-directed form of [`sigqueue_deliver_imported`]
/// (`rt_sigqueueinfo(pid)`, `pidfd_send_signal` with info): queue the payload
/// on the thread group's shared set (`kill_pid_info` -> `PIDTYPE_TGID`).
/// `None` = RT queue full (-EAGAIN).
fn sigqueue_deliver_imported_group(target: u64, sig: u32, info: ImportedSiginfo) -> Option<usize> {
    raise_group_signal(target, sig, imported_for(target, sig, info))
}

#[inline]
fn siginfo_requires_self_target(info: ImportedSiginfo) -> bool {
    const SI_TKILL: i32 = -6;
    info.code >= 0 || info.code == SI_TKILL
}

// ── futex — minimal scaffold ────────────────────────────────────────
//
// Linux futex(2) is the kernel-side primitive backing pthread
// mutexes / condvars / once-init. Even a no-op handler lets
// libstdc++ + glibc thread fixtures load. NARF is single-
// threaded; there are no waiters to wake or block.
//
// Honoured ops (after stripping the FUTEX_PRIVATE / FUTEX_CLOCK_
// REALTIME bits):
//   FUTEX_WAIT (0): would block until the futex word is woken
//                   or the timeout fires. Single-threaded NARF
//                   has no other task to do the wake, so we
//                   return 0 (the spec permits spurious wakes
//                   so the caller will re-check the condition).
//   FUTEX_WAKE (1): would wake up to `val` waiters. We have
//                   none; return 0.
//
// Anything else returns -1 with the libc shim setting
// errno = ENOSYS.

const FUTEX_WAIT: u64 = 0;
const FUTEX_WAKE: u64 = 1;
/// `FUTEX_REQUEUE` (3) / `FUTEX_CMP_REQUEUE` (4): wake up to `val` waiters
/// on `uaddr`, then MOVE up to `val2` more onto `uaddr2`'s wait queue
/// WITHOUT waking them (they wake on a later `FUTEX_WAKE` of `uaddr2`).
/// CMP additionally fails with -EAGAIN unless `*uaddr == val3`.
///
/// musl's condvar depends on this: `pthread_cond_broadcast` wakes only the
/// oldest waiter directly; each woken waiter then hands off to the next via
/// `unlock_requeue(&node.prev->barrier, &m->_m_lock, ...)`, which zeroes
/// the next waiter's barrier word and REQUEUES its (still-parked) kernel
/// wait onto the mutex so the eventual mutex unlock wakes it. Returning a
/// non-ENOSYS error here made musl treat the requeue as done — the waiter
/// stayed parked on a barrier word nobody would ever wake again (musl's
/// `unlock()` only wakes when the swap saw 2, and the word was already 0)
/// — a permanent, deterministic strand of any broadcast to >= 2 parked
/// waiters. That is the `condbcast_smoke` hang and the mechanism behind
/// the "SMP scheduler-resume strand" class of wedges.
const FUTEX_REQUEUE: u64 = 3;
const FUTEX_CMP_REQUEUE: u64 = 4;
/// `FUTEX_WAKE_OP` (5): atomically RMW a second futex word, wake `val`
/// waiters on `uaddr`, and — if the pre-RMW value satisfies an encoded
/// comparison — wake `val2` waiters on `uaddr2`. glibc's (and Qt's)
/// pthread_cond_signal/broadcast use this to wake a condvar waiter while
/// bumping the condvar's internal sequence word in one call. Without it,
/// a Qt6 worker thread's wake of the main thread was dropped and the app
/// deadlocked at startup (the kcalc QtWayland-init hang).
const FUTEX_WAKE_OP: u64 = 5;
/// `FUTEX_WAIT_BITSET` (9) / `FUTEX_WAKE_BITSET` (10): wait/wake gated by
/// a 32-bit bitmask. The waiter's bitset is queued with it, and a wake takes
/// only waiters whose bitset intersects its own (`futex_wake`).
const FUTEX_WAIT_BITSET: u64 = 9;
const FUTEX_WAKE_BITSET: u64 = 10;
const FUTEX_PRIVATE: u64 = 0x80;
const FUTEX_CLOCK_REALTIME: u64 = 0x100;
const FUTEX_OP_MASK: u64 = !(FUTEX_PRIVATE | FUTEX_CLOCK_REALTIME);

/// `futex_init_timeout`: when the wait with the optional `struct timespec *` of
/// a futex call ends. `FUTEX_WAIT` supplies a relative duration; all others
/// supply an absolute time, on CLOCK_REALTIME only when requested, and
/// otherwise on the CLOCK_MONOTONIC of the caller's time namespace.
fn futex_timeout_deadline(
    timeout_ptr: u64,
    absolute: bool,
    realtime: bool,
    time32: bool,
) -> Result<Option<SleepTarget>, i64> {
    if timeout_ptr == 0 {
        return Ok(None);
    }
    // `get_timespec64` reads a `struct __kernel_timespec`; the i386
    // `futex` (240, `sys_futex_time32`) has `get_old_timespec32` read an
    // 8-byte `struct old_timespec32` instead. Both then pass the same
    // `timespec64_valid` check.
    let (seconds, nanoseconds) = if time32 {
        let mut bytes = [0u8; 8];
        // SAFETY: the syscall supplied a `const struct old_timespec32 *`;
        // uaccess validates the range and SMAP-brackets the read.
        unsafe { copy_from_user(&mut bytes, timeout_ptr) }.map_err(|_| EFAULT)?;
        (
            i64::from(i32::from_ne_bytes(bytes[0..4].try_into().unwrap())),
            i64::from(i32::from_ne_bytes(bytes[4..8].try_into().unwrap())),
        )
    } else {
        let mut bytes = [0u8; 16];
        // SAFETY: the syscall supplied a `const struct timespec *`; uaccess
        // validates the range and SMAP-brackets the fixed-size read.
        unsafe { copy_from_user(&mut bytes, timeout_ptr) }.map_err(|_| EFAULT)?;
        (
            i64::from_ne_bytes(bytes[0..8].try_into().unwrap()),
            i64::from_ne_bytes(bytes[8..16].try_into().unwrap()),
        )
    };
    if seconds < 0 || !(0..1_000_000_000).contains(&nanoseconds) {
        return Err(EINVAL);
    }
    let requested = (seconds as u64)
        .saturating_mul(1_000_000_000)
        .saturating_add(nanoseconds as u64);
    Ok(Some(match absolute {
        true if realtime => SleepTarget::at(true, requested),
        true => {
            let monotonic = narf_scheduler::narf_time::hrtimer::ClockId::Monotonic;
            SleepTarget::at(false, crate::time_ns::ktime_to_host(monotonic, requested))
        }
        false => {
            let now = narf_scheduler::narf_time::monotonic_ns();
            SleepTarget::at(false, now.saturating_add(requested))
        }
    }))
}

/// Perform `FUTEX_WAKE_OP` (Linux `kernel/futex/core.c::futex_wake_op`).
/// `nr_wake`/`nr_wake2` = arg2/arg3, `uaddr2` = arg4, `encoded_op` = arg5.
/// Returns the syscall result (total woken, or a negative errno).
fn futex_wake_op(
    private: bool,
    key: FutexKey,
    nr_wake: u32,
    nr_wake2: u32,
    uaddr2: u64,
    encoded_op: u32,
) -> i64 {
    // `arch_futex_atomic_op_inuser` reports an op it does not implement as
    // -ENOSYS, not -EINVAL (`arch/x86/include/asm/futex.h`); so does the
    // cmp switch in `futex_atomic_op_inuser`.
    // Linux keys BOTH words through `get_futex_key` before touching either
    // (`kernel/futex/waitwake.c::futex_wake_op`). `uaddr` was keyed by the
    // caller; keying `uaddr2` here is what makes a skewed second address
    // -EINVAL and an unmapped one -EFAULT *before* any RMW work happens —
    // and it is what lets the RMW below assume 4-byte alignment, which
    // aarch64's `ldxr` requires outright.
    let key2 = match get_futex_key(private, uaddr2) {
        Ok(k) => k,
        Err(e) => return -e,
    };
    // Decode the op word: [31:28]=op (bit 0x8 = OPARG_SHIFT), [27:24]=cmp,
    // [23:12]=oparg, [11:0]=cmparg.
    let op_raw = (encoded_op >> 28) & 0xF;
    let oparg_shift = op_raw & 0x8 != 0;
    let op = op_raw & 0x7;
    let cmp = (encoded_op >> 24) & 0xF;
    // Both operands are SIGNED 12-bit fields — Linux sign-extends them with
    // `sign_extend32(.., 11)`. Reading them as unsigned turns the common
    // `FUTEX_OP_ADD` of -1 into +4095, and every negative `cmparg`
    // comparison into a large-positive one.
    let mut oparg = sign_extend_12(encoded_op >> 12);
    let cmparg = sign_extend_12(encoded_op);
    if oparg_shift {
        // Linux masks a shift count out of range (and warns) rather than
        // failing the call, so a negative `oparg` shifts by `oparg & 31`.
        oparg = 1i32 << (oparg & 31);
    }
    // RMW *uaddr2 as ONE atomic operation.
    //
    // Doing this as copy_from_user + compute + copy_to_user is not one
    // operation: two CPUs interleaving inside that window each write back a
    // value derived from the same stale load, and one update is lost. That
    // is observable from unprivileged userspace — see the
    // `futex_wakeop_smoke` musl-demo case, which loses ~6% of its updates
    // against the split version and none against this one. Linux uses a
    // single locked instruction per arm for exactly this reason; only the
    // UP fallback in `include/asm-generic/futex.h` splits the access, and
    // even that holds `preempt_disable()`.
    //
    // The compute-and-retry loop is Linux's own shape for the arms x86 has
    // no single instruction for (OR/ANDN/XOR go through a `cmpxchg` loop);
    // applying it uniformly keeps one code path for all five.
    let mut b = [0u8; 4];
    // SAFETY: copy_from_user range-validates uaddr2 + SMAP-brackets the read.
    if unsafe { copy_from_user(&mut b, uaddr2) }.is_err() {
        return -EFAULT;
    }
    let mut cur = u32::from_ne_bytes(b);
    let oldval = loop {
        let newval = match op {
            0 => oparg as u32,                   // FUTEX_OP_SET
            1 => cur.wrapping_add(oparg as u32), // FUTEX_OP_ADD
            2 => cur | oparg as u32,             // FUTEX_OP_OR
            3 => cur & !(oparg as u32),          // FUTEX_OP_ANDN
            4 => cur ^ oparg as u32,             // FUTEX_OP_XOR
            _ => return -ENOSYS,
        };
        // SAFETY: uaddr2 is range- and alignment-validated by the
        // `get_futex_key` above; the guarded cmpxchg brackets the user
        // access and reports an unrecoverable fault as Err.
        match unsafe { cmpxchg_user_u32(uaddr2, cur, newval) } {
            // Observing exactly what we compared against means the store
            // landed, so `cur` is the pre-op value Linux reports as oldval.
            Ok(seen) if seen == cur => break cur,
            // Someone else wrote first: recompute from what is there now.
            Ok(seen) => cur = seen,
            Err(e) => return -(e as i64),
        }
    };
    // Linux checks the comparison after the RMW, but before dequeuing either
    // queue. An unknown comparison still updates the word, then returns ENOSYS
    // without waking a waiter.
    let ov = oldval as i32;
    let cond = match cmp {
        0 => ov == cmparg, // FUTEX_OP_CMP_EQ
        1 => ov != cmparg, // NE
        2 => ov < cmparg,  // LT
        3 => ov <= cmparg, // LE
        4 => ov > cmparg,  // GT
        5 => ov >= cmparg, // GE
        _ => return -ENOSYS,
    };
    // Both loops test their signed limit after dequeuing the first waiter.
    futex_bump_counter_key(key);
    let wake = |key, count| {
        futex_wake_checked(key, classic_futex_wake_count(count), FUTEX_BITSET_MATCH_ANY)
    };
    let mut woken = match wake(key, nr_wake) {
        Ok(woken) => woken as i64,
        Err(errno) => return -errno,
    };
    if cond {
        futex_bump_counter_key(key2);
        match wake(key2, nr_wake2) {
            Ok(more) => woken += more as i64,
            Err(errno) => return -errno,
        }
    }
    woken
}

/// Classic WAKE and WAKE_OP compare a signed limit after the first dequeue.
/// Requeue and the futex2 strict-zero shortcut have separate count rules.
#[inline]
fn classic_futex_wake_count(count: u32) -> u32 {
    (count as i32).max(1) as u32
}

/// Sign-extend the low 12 bits of a `FUTEX_WAKE_OP` operand field, matching
/// Linux's `sign_extend32(value, 11)`. Both `oparg` and `cmparg` are signed
/// 12-bit fields packed into the encoded op word.
#[inline]
fn sign_extend_12(value: u32) -> i32 {
    ((value & 0xFFF) as i32) << 20 >> 20
}

/// Per-uaddr wait counter. FUTEX_WAKE bumps it; FUTEX_WAIT samples
/// it before parking and re-samples on every poll iteration —
/// progress means a wake landed. Futex semantics aren't strictly
/// "queue + dequeue" — Linux models them as "tagged wakeup events",
/// and the counter gives us that without per-task ownership, which
/// keeps the implementation lock-free except for the table mutation.
#[derive(Copy, Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) struct FutexKey {
    /// Which object the key names, with its kind in the low three bits
    /// (`FUTEX_NS_KIND_MASK`): an `Arc<AddressSpace>` pointer (kind 0, a
    /// `FUTEX_PRIVATE` op), that pointer `| FUTEX_NS_MMSHARED` (a shared op
    /// on a private mapping), or one of the object kinds below.
    namespace: u64,
    /// Object identity for the object kinds (`[st_dev, st_ino]` for an
    /// inode key, `[0, backing identity]` for an inode-less file object or a
    /// System V segment); zero for the mm-scoped kinds.
    object: [u64; 2],
    /// The address inside the object: the user virtual address for the
    /// mm-scoped kinds, the absolute file offset for a file key, the byte of
    /// the segment for a System V one, the physical address of the word for a
    /// shared mapping without an owner row.
    uaddr: u64,
    /// `key->both.node`. `FUTEX_NO_NODE` (-1) for every futex that did not
    /// ask for NUMA/MPOL hashing, which is all of the classic `futex(2)`
    /// ABI. Part of the key, so two futex2 waiters that named different
    /// nodes for one address do not share a wait queue.
    node: i32,
}

#[inline]
/// Raw key constructor for an address that has ALREADY been validated.
///
/// Internal wake/register/robust-list paths hold an address they recorded
/// from a syscall that already went through [`get_futex_key`], so they use
/// this directly. Anything reached from a raw syscall ARGUMENT must not:
/// see `get_futex_key`.
pub(crate) fn futex_key(namespace: u64, uaddr: u64) -> FutexKey {
    FutexKey {
        namespace,
        object: [0; 2],
        uaddr,
        node: handler_sys_futex_wait::FUTEX_NO_NODE,
    }
}

/// `kernel/futex/core.c::get_futex_key` — the single funnel from a
/// user-supplied futex address to a key.
///
/// ```text
/// key->both.offset = address % PAGE_SIZE;
/// if (unlikely((address % sizeof(u32)) != 0))   return -EINVAL;
/// address -= key->both.offset;
/// if (unlikely(!access_ok(uaddr, size)))        return -EFAULT;
/// ```
///
/// This exists to make one class of bug unrepresentable rather than merely
/// tested-against. Every futex entry point used to validate its own
/// address, and three of them independently grew a "null address is fine"
/// shortcut — the classic FUTEX_WAIT arm, the shared `futex_block`
/// that the FUTEX2 path uses, and `futex_wake`'s zero-count arm. Each had
/// its own justification, and fixing one left the others, because nothing
/// connected them.
///
/// With the decision made HERE, an entry point cannot decide differently:
/// it never sees the raw address, only a key or an errno. A new futex op
/// that forgets to call this does not compile into a working handler,
/// because it has no other way to obtain a key from an argument.
///
/// Note the ORDER — alignment before accessibility — so a misaligned
/// address is -EINVAL even when it is also unreadable.
/// The span a futex2 word occupies, which is BOTH its natural-alignment
/// modulus and its `access_ok` length:
/// `size = futex_size(flags); if (flags & FLAGS_NUMA) size *= 2;`
/// (`kernel/futex/core.c::get_futex_key`). A `FUTEX2_NUMA` futex is a pair
/// — value word then node word — so it must be 8-byte aligned, not 4.
pub(crate) fn futex2_word_span(flags: u64) -> u64 {
    let word = 1u64 << (flags & handler_sys_futex_wait::FUTEX2_SIZE_MASK);
    if flags & handler_sys_futex_wait::FUTEX2_NUMA != 0 {
        word * 2
    } else {
        word
    }
}

pub(crate) fn get_futex_key(private: bool, uaddr: u64) -> Result<FutexKey, i64> {
    // The classic `futex(2)` ABI has no width or NUMA bits: it is always a
    // single 32-bit word with no node.
    get_futex_key_flags(private, uaddr, handler_sys_futex_wait::FUTEX2_SIZE_U32)
}

/// [`get_futex_key`] with FUTEX_WRITE, for a word that the kernel is going to
/// write: `get_user_pages_fast` refuses a shared one in a read-only mapping.
pub(crate) fn get_futex_key_write(private: bool, uaddr: u64) -> Result<FutexKey, i64> {
    let key = get_futex_key(private, uaddr)?;
    let mapping = match private {
        true => None,
        false => current_address_space().and_then(|mm| mm.page_backing(VirtAddr::new(uaddr))),
    };
    if mapping.is_some_and(|(perms, _)| !perms.contains(RegionPerms::WRITE)) {
        return Err(EFAULT);
    }
    Ok(key)
}

/// `get_futex_key()` for the futex2 ABI, which can ask for NUMA and MPOL
/// hashing (`kernel/futex/core.c::get_futex_key`).
///
/// `flags` is a futex2 flag word, already validated by `futex2_flags_valid`.
///
/// Rejection order, which Linux fixes and this reproduces: alignment
/// (-EINVAL) before accessibility (-EFAULT), then the node word's own
/// readability (-EFAULT) before its validity (-EINVAL).
pub(crate) fn get_futex_key_flags(private: bool, uaddr: u64, flags: u64) -> Result<FutexKey, i64> {
    use handler_sys_futex_wait::{FUTEX2_MPOL, FUTEX2_NUMA, FUTEX2_SIZE_MASK, FUTEX_NO_NODE};
    let numa = flags & FUTEX2_NUMA != 0;
    let word = 1u64 << (flags & FUTEX2_SIZE_MASK);
    let span = futex2_word_span(flags);
    if uaddr % span != 0 {
        return Err(EINVAL);
    }
    // `access_ok(uaddr, size)`. A null address is not special-cased here;
    // it passes range validation, as in Linux. A shared op faults on it
    // below, where it looks up the page. A private op gets a key for it, and
    // faults only if it goes on to read the word: a private wake or plain
    // requeue does not, and finds nobody. So no separate `uaddr == 0` arm
    // should ever be written again.
    if validate_user_range(uaddr, span as usize).is_err() {
        return Err(EFAULT);
    }

    let mut node = FUTEX_NO_NODE;
    let mut node_updated = false;
    if numa {
        // The node lives in the second half of the doubled word.
        let naddr = uaddr + word;
        let mut b = [0u8; 4];
        // SAFETY: range-validated above as part of `span`.
        if unsafe { copy_from_user(&mut b, naddr) }.is_err() {
            return Err(EFAULT);
        }
        node = i32::from_ne_bytes(b);
        if node != FUTEX_NO_NODE
            && ((node as u32) as usize >= narf_memory::FRAME_MAX_NUMA_NODES
                || narf_memory::online_node_mask() & (1u64 << (node as u32)) == 0)
        {
            return Err(EINVAL);
        }
    }
    // MPOL resolves the node only when userspace did not name one.
    if node == FUTEX_NO_NODE && flags & FUTEX2_MPOL != 0 {
        node = futex_mpol_node(uaddr);
        node_updated = true;
    }
    if numa {
        // An unnamed node resolves to the caller's own, and the resolution
        // is REPORTED BACK: userspace reads the node it actually got.
        if node == FUTEX_NO_NODE {
            node = narf_memory::current_cpu_node() as i32;
            node_updated = true;
        }
        if node_updated {
            let naddr = uaddr + word;
            // SAFETY: range-validated above as part of `span`.
            if unsafe { copy_to_user(naddr, &node.to_ne_bytes()) }.is_err() {
                return Err(EFAULT);
            }
        }
    }
    // `if (!fshared) { key->private.mm = mm; key->private.address = address;
    // return 0; }` — a FUTEX_PRIVATE op never looks at the VMA. Only a
    // shared op resolves what backs the word.
    let base = if private {
        FutexKey {
            namespace: current_address_space()
                .map(|space| futex_namespace_for_address_space(&space))
                .unwrap_or(0),
            object: [0; 2],
            uaddr,
            node,
        }
    } else {
        match current_address_space() {
            Some(space) => futex_shared_key_in(&space, uaddr, true)?,
            // No mm at all: only the kernel-test harness runs syscalls like
            // that, and it has nothing to resolve a mapping against.
            None => futex_key(0, uaddr),
        }
    };
    Ok(FutexKey { node, ..base })
}

/// Namespace for a futex operation. Private futexes are scoped to the live
/// AddressSpace Arc; CLONE_VM threads share it, unrelated processes do not.
#[inline]
fn futex_namespace_for_address_space(space: &Arc<AddressSpace>) -> u64 {
    Arc::as_ptr(space) as usize as u64
}

/// Low bits of [`FutexKey::namespace`] that carry the key KIND. An
/// `Arc<AddressSpace>` pointer is at least 8-aligned, so a namespace with any
/// of these bits set can never equal an mm namespace — an object key can
/// never collide with a private one.
const FUTEX_NS_KIND_MASK: u64 = 7;
/// `FUT_OFF_MMSHARED`: a SHARED op on a word in a PRIVATE mapping. Linux keys
/// it `(mm, address)` like a private op but with this flag in `offset`, so a
/// private op and a shared op on the same word are DIFFERENT futexes
/// (`futex_match` compares `offset` too).
const FUTEX_NS_MMSHARED: u64 = 1;
/// A shared mapping without an owner row (narf's own `shmem_map`, a device
/// ring): the key is the physical address of the word. The frames of such a
/// mapping are pinned to its object for the object's life — they are never
/// migrated or swapped (`AddressSpace::page_backing`) — so the frame identifies
/// the object page exactly, across fork and across processes. Linux has no such
/// mapping. `MAP_SHARED | MAP_ANONYMOUS` memory has an owner row and is keyed
/// like a file.
const FUTEX_NS_SHARED_PHYS: u64 = 2;
/// A file-backed `MAP_SHARED` mapping (memfd, tmpfs, device, page cache):
/// `FUT_OFF_INODE`, keyed `[st_dev, st_ino]` + absolute file offset.
const FUTEX_NS_SHARED_INODE: u64 = 3;
/// System V shared memory: `FUT_OFF_INODE` of the segment's shmem inode, here
/// the handle of its backing, + the offset in the segment. Its frames may move
/// (`move_pages`), the segment stays the same object.
const FUTEX_NS_SHARED_SYSV: u64 = 4;
/// A file object that reports no inode number: keyed by its mmap backing
/// identity + file offset instead.
const FUTEX_NS_SHARED_FILEOBJ: u64 = 5;

/// Whether `namespace` is mm-scoped (private op, or shared op on a private
/// mapping) — i.e. whether a key's address component is the user VA.
#[inline]
fn futex_ns_is_mm_scoped(namespace: u64) -> bool {
    namespace & FUTEX_NS_KIND_MASK <= FUTEX_NS_MMSHARED
}

/// Publish a FUTEX_WAIT park target: the word to re-read (`uaddr`, in the
/// waiter's own mm), the key to queue on, and the waiter's bitset.
/// `futex_uaddr` is stored LAST — it is the "parked" flag the park loop
/// keys off, so the rest of the key must be visible before it.
pub(crate) fn futex_park_publish(
    uc: &crate::user_task::UserTaskCtx,
    uaddr: u64,
    key: FutexKey,
    bitset: u32,
) {
    futex_park_store_key(uc, key, bitset);
    uc.futex_uaddr.store(uaddr, Ordering::Release);
}

fn futex_park_store_key(uc: &crate::user_task::UserTaskCtx, key: FutexKey, bitset: u32) {
    uc.futex_key_object[0].store(key.object[0], Ordering::Release);
    uc.futex_key_object[1].store(key.object[1], Ordering::Release);
    uc.futex_key_addr.store(key.uaddr, Ordering::Release);
    uc.futex_key_meta.store(
        (u64::from(bitset) << 32) | u64::from((key.node as u32).wrapping_add(1)),
        Ordering::Release,
    );
    uc.futex_namespace.store(key.namespace, Ordering::Release);
}

/// The key a parked task is queued under, or `None` when it is not
/// futex-parked. The single decoder of the park fields — every register,
/// drop and census path goes through it, so none of them can rebuild a
/// shared key from the user VA (which names nothing for an object key).
pub(crate) fn futex_park_key(uc: &crate::user_task::UserTaskCtx) -> Option<FutexKey> {
    let uaddr = uc.futex_uaddr.load(Ordering::Acquire);
    if uaddr == 0 {
        return None;
    }
    Some(futex_park_key_parts(uc, uaddr).0)
}

/// `(key, bitset)` of the park target, for a known non-zero `uaddr`.
fn futex_park_key_parts(uc: &crate::user_task::UserTaskCtx, uaddr: u64) -> (FutexKey, u32) {
    let namespace = uc.futex_namespace.load(Ordering::Acquire);
    let meta = uc.futex_key_meta.load(Ordering::Acquire);
    let node = (meta as u32).wrapping_sub(1) as i32;
    let bitset = match (meta >> 32) as u32 {
        // A zero bitset never parks (`if (!bitset) return -EINVAL`), so zero
        // means "never published" — a plain FUTEX_WAIT.
        0 => FUTEX_BITSET_MATCH_ANY,
        b => b,
    };
    let key = if futex_ns_is_mm_scoped(namespace) {
        FutexKey {
            namespace,
            object: [0; 2],
            uaddr,
            node,
        }
    } else {
        FutexKey {
            namespace,
            object: [
                uc.futex_key_object[0].load(Ordering::Acquire),
                uc.futex_key_object[1].load(Ordering::Acquire),
            ],
            uaddr: uc.futex_key_addr.load(Ordering::Acquire),
            node,
        }
    };
    (key, bitset)
}

/// The shared-op half of `kernel/futex/core.c::get_futex_key`, against
/// `space`: which object the word at `uaddr` lives in.
///
///   * PRIVATE mapping (anonymous, heap, stack, `MAP_PRIVATE` file):
///     `(mm, address)` + `FUT_OFF_MMSHARED` — per process, never shared
///     with another mm that happens to use the same address.
///   * `MAP_SHARED` file (memfd, tmpfs, device) or anonymous memory:
///     `(inode, file offset)`, or the object where it has no inode, so
///     every mapping of the object, at any address, in any process, is one
///     futex.
///   * System V shared memory: `(segment, offset)`, for every attachment of it.
///   * a shared mapping without an owner row: the physical word (see
///     [`FUTEX_NS_SHARED_PHYS`]).
///
/// Linux runs `get_user_pages_fast` here, which faults the page in and fails
/// with -EFAULT when nothing is mapped. `may_fault` lets the syscall path do
/// the same for a not-yet-resident shared page; the exit and clone paths,
/// which run outside the owning mm, pass `false` and settle for the mm key.
///
/// LINUX-GAP: a READ-ONLY `MAP_PRIVATE` file page that was never COW-broken
/// is still a page-cache page on Linux and gets an inode key; NARF backs
/// every private file page with a private frame, so it gets the mm key.
pub(crate) fn futex_shared_key_in(
    space: &Arc<AddressSpace>,
    uaddr: u64,
    may_fault: bool,
) -> Result<FutexKey, i64> {
    let mm_key = || FutexKey {
        namespace: futex_namespace_for_address_space(space) | FUTEX_NS_MMSHARED,
        object: [0; 2],
        uaddr,
        node: handler_sys_futex_wait::FUTEX_NO_NODE,
    };
    let mut faulted = false;
    loop {
        let Some((perms, phys)) = space.page_backing(VirtAddr::new(uaddr)) else {
            // A kernel-half word is only reachable under the kernel-test
            // buffer opt-in; it has no VMA by construction.
            if uaddr >= AddressSpace::USER_HALF_END {
                return Ok(mm_key());
            }
            // `get_user_pages_fast` on an unmapped address.
            return Err(EFAULT);
        };
        if !perms.contains(narf_memory::RegionPerms::SHARED) {
            return Ok(mm_key());
        }
        // `get_user_pages_fast` fails on an MADV_GUARD_INSTALL marker, and
        // on a `VM_IO | VM_PFNMAP` VMA (a perf ring): `check_vma_flags`.
        // Only a device mapping's region can be one.
        if space.is_guard_page(VirtAddr::new(uaddr))
            || (perms.contains(narf_memory::RegionPerms::LOCK_EXEMPT)
                && !perms.contains(narf_memory::RegionPerms::PINNABLE_RAM)
                && crate::mapped_file::gup_refused_at(space.identity(), uaddr))
        {
            return Err(EFAULT);
        }
        let sysv = perms.contains(narf_memory::RegionPerms::SYSV_SHM);
        if let Some((handle, offset)) = sysv
            .then(|| shm_object_at(shm_as_key(space), uaddr))
            .flatten()
        {
            return Ok(FutexKey {
                namespace: FUTEX_NS_SHARED_SYSV,
                object: [0, handle],
                uaddr: offset,
                node: handler_sys_futex_wait::FUTEX_NO_NODE,
            });
        }
        if let Some(key) = crate::mapped_file::shared_futex_key_at(space.identity(), uaddr) {
            let (namespace, object) = match key.identity {
                crate::mapped_file::SharedFutexIdentity::Inode { device, inode } => {
                    (FUTEX_NS_SHARED_INODE, [device, inode])
                }
                crate::mapped_file::SharedFutexIdentity::Object(identity) => {
                    (FUTEX_NS_SHARED_FILEOBJ, [0, identity])
                }
            };
            return Ok(FutexKey {
                namespace,
                object,
                uaddr: key.offset,
                node: handler_sys_futex_wait::FUTEX_NO_NODE,
            });
        }
        if phys.raw() != 0 {
            return Ok(FutexKey {
                namespace: FUTEX_NS_SHARED_PHYS,
                object: [0; 2],
                uaddr: phys.raw() + (uaddr & 0xfff),
                node: handler_sys_futex_wait::FUTEX_NO_NODE,
            });
        }
        if !may_fault || faulted {
            return Ok(mm_key());
        }
        // Fault the shared page in (the guarded user read demand-backs it)
        // and look again, as `get_user_pages_fast` would.
        faulted = true;
        let mut b = [0u8; 4];
        // SAFETY: range-validated by the caller; copy_from_user faults the
        // page in through the normal demand path and SMAP-brackets the read.
        if unsafe { copy_from_user(&mut b, uaddr) }.is_err() {
            return Err(EFAULT);
        }
    }
}

const FUTEX_BUCKET_COUNT: usize = 64;

#[inline]
pub(crate) fn futex_bucket_index(key: FutexKey) -> usize {
    // Futex words are normally 4-byte aligned and adjacent words are common,
    // so mix rather than masking the low address bits directly.
    let mut x = key.uaddr ^ key.namespace.rotate_left(17);
    // Object keys only; zero for every mm-scoped key, which therefore hashes
    // exactly as before object keys existed.
    x ^= key.object[0].rotate_left(29) ^ key.object[1].rotate_left(7);
    // Only a futex that actually named a node perturbs the index. Linux
    // selects a per-node bucket ARRAY rather than stirring the index, so a
    // no-node futex — every classic `futex(2)` — must hash exactly as it did
    // before NUMA keys existed.
    if key.node != handler_sys_futex_wait::FUTEX_NO_NODE {
        x ^= ((key.node as u32) as u64).rotate_left(43);
    }
    x ^= x >> 30;
    x = x.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x ^= x >> 27;
    x = x.wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^= x >> 31;
    x as usize & (FUTEX_BUCKET_COUNT - 1)
}

#[repr(align(64))]
struct FutexCounterBucket {
    generation: AtomicU64,
}

impl FutexCounterBucket {
    const fn new() -> Self {
        Self {
            generation: AtomicU64::new(0),
        }
    }
}

// Wake history must be fixed-size, including wakes with no queued waiter.
// A per-key map leaked one entry for every short-lived pthread's clear-tid
// address. Permanent bucket stamps also avoid retiring a key while a waiter
// is between its word read and queue registration.
const _: () = assert!(core::mem::size_of::<FutexCounterBucket>() == 64);
static FUTEX_WAKE_COUNTERS: [FutexCounterBucket; FUTEX_BUCKET_COUNT] =
    [const { FutexCounterBucket::new() }; FUTEX_BUCKET_COUNT];

fn futex_wake_counter_key(key: FutexKey) -> u64 {
    FUTEX_WAKE_COUNTERS[futex_bucket_index(key)]
        .generation
        .load(Ordering::Acquire)
}

pub(crate) fn futex_bump_counter_key(key: FutexKey) {
    // Publish the userspace word store before attempting the queue lock.
    // If dequeue finishes before a waiter's queue insertion, that bucket's
    // unlock/acquire pair makes this increment happen-before its post-queue
    // generation load. If dequeue is later, it finds the registered waiter.
    FUTEX_WAKE_COUNTERS[futex_bucket_index(key)]
        .generation
        .fetch_add(1, Ordering::Release);
}

fn futex_wake_counter(uaddr: u64) -> u64 {
    futex_wake_counter_key(futex_key(0, uaddr))
}

fn futex_bump_counter(uaddr: u64) {
    futex_bump_counter_key(futex_key(0, uaddr));
}

/// Advisory hash-bucket `FUTEX_WAKE` generation. The user-task poll routine
/// snapshots this (`futex_park_gen`) before parking and re-reads it after
/// registering the waker. A change requires rechecking the word; it does not
/// prove this exact key was woken. Queue removal always matches the full key.
/// Public mirror of `futex_wake_counter`.
pub fn futex_gen(uaddr: u64) -> u64 {
    futex_wake_counter(uaddr)
}

#[cfg_attr(target_arch = "aarch64", allow(dead_code))]
pub(crate) fn futex_gen_key(key: FutexKey) -> u64 {
    futex_wake_counter_key(key)
}

/// `FUTEX_WAIT` seqlock read: sample the bucket wake generation FIRST,
/// then read the futex word. This ORDER is load-bearing. The generation is a
/// seqlock the waiter reads as "sample gen → read value → (at park) recheck
/// gen": a `FUTEX_WAKE` that races between the word read and the park
/// registration bumps the generation PAST this snapshot, so the park guard
/// (`futex_gen(uaddr) != futex_park_gen`) detects it and the waiter re-checks
/// instead of parking. Sampling the generation AFTER the word read loses that
/// wake — the waiter captures the post-bump generation, parks, and the guard
/// sees "no change": the classic futex lost-wakeup that deadlocks a contended
/// pthread mutex/condvar under SMP (invisible at SMP=1, where no waker can run
/// between the read and the park). Returns `(gen, *uaddr)`, or `None` if
/// `read_word` reports a fault. `read_word` is a closure so the exact
/// user-memory read (or, in tests, an injected racing bump) is the caller's.
/// Hash collisions conservatively cause an extra word read in `futex_block`;
/// that wait succeeds only when its exact queue entry was actually dequeued.
pub(crate) fn futex_wait_seqlock_read(
    uaddr: u64,
    read_word: impl FnOnce() -> Option<u32>,
) -> Option<(u64, u32)> {
    futex_wait_seqlock_read_key(futex_key(0, uaddr), read_word)
}

pub(crate) fn futex_wait_seqlock_read_key(
    key: FutexKey,
    read_word: impl FnOnce() -> Option<u32>,
) -> Option<(u64, u32)> {
    let gen = futex_wake_counter_key(key);
    let current = read_word()?;
    Some((gen, current))
}

/// Test-only: bump a uaddr's wake generation (models a `FUTEX_WAKE`), so a
/// seqlock-ordering test can inject a wake that races the futex-word read.
#[doc(hidden)]
pub fn __test_futex_bump_counter(uaddr: u64) {
    futex_bump_counter(uaddr);
}

/// Slot 0 is the re-execute park-loop registration; slots 1.. are
/// handler-driven waits, one per futex_waitv entry.
const FUTEX_PARK_SLOT: u32 = 0;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct FutexLocation {
    key: FutexKey,
    handle: Option<futex_queue::Handle>,
}

/// The single-word hot path stores its location inline. Vector waits allocate
/// one location array; neither form allocates an index node for each enqueue.
enum FutexLocations {
    One(FutexEntry),
    Many(alloc::boxed::Box<[FutexEntry]>),
}

struct FutexEntry {
    location: narf_lib::sync::IrqSafeSpinLock<FutexLocation>,
    woken: core::sync::atomic::AtomicBool,
}

/// Linux futex_q's lock-pointer retry, represented by a key and a stable
/// generation-checked slot handle. Requeue changes both under the source and
/// destination bucket locks. Unqueue revalidates the location after locking.
/// Queue entries hold an Arc so task teardown cannot leave dangling state.
pub struct FutexQ {
    locations: FutexLocations,
    woken: core::sync::atomic::AtomicBool,
}

impl core::fmt::Debug for FutexQ {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let len = match &self.locations {
            FutexLocations::One(_) => 1,
            FutexLocations::Many(entries) => entries.len(),
        };
        f.debug_struct("FutexQ").field("entries", &len).finish()
    }
}

impl FutexQ {
    fn new(mut keys: impl ExactSizeIterator<Item = FutexKey>) -> Self {
        let entry = |key| FutexEntry {
            location: narf_lib::sync::IrqSafeSpinLock::new(FutexLocation { key, handle: None }),
            woken: core::sync::atomic::AtomicBool::new(false),
        };
        Self {
            locations: if keys.len() == 1 {
                FutexLocations::One(entry(keys.next().expect("single futex key")))
            } else {
                FutexLocations::Many(keys.map(entry).collect())
            },
            woken: core::sync::atomic::AtomicBool::new(false),
        }
    }

    fn single_cached(
        cache: &narf_lib::sync::IrqSafeSpinLock<Option<Arc<Self>>>,
        key: FutexKey,
    ) -> Arc<Self> {
        let mut cache = cache.lock();
        if let Some(wait) = cache.as_mut().and_then(Arc::get_mut) {
            // Unique ownership excludes queue entries and detached wakers.
            // No old producer can publish completion into this registration.
            *wait = Self::new(core::iter::once(key));
        } else {
            *cache = Some(Arc::new(Self::new(core::iter::once(key))));
        }
        cache
            .as_ref()
            .expect("single futex cache initialized")
            .clone()
    }

    fn entry(&self, idx: usize) -> &FutexEntry {
        match &self.locations {
            FutexLocations::One(entry) => {
                assert_eq!(idx, 0);
                entry
            }
            FutexLocations::Many(entries) => &entries[idx],
        }
    }

    fn location(&self, idx: usize) -> &narf_lib::sync::IrqSafeSpinLock<FutexLocation> {
        &self.entry(idx).location
    }

    /// Publish only an actual wake dequeue, under the owning bucket lock.
    /// Cancellation and requeue never complete a wait. This is Linux's
    /// release-store of NULL to futex_q::lock_ptr: a successful waiter can
    /// finish without taking the bucket lock again.
    fn mark_woken(&self, idx: usize) {
        self.entry(idx).woken.store(true, Ordering::Release);
        self.woken.store(true, Ordering::Release);
    }

    fn has_woken(&self) -> bool {
        self.woken.load(Ordering::Acquire)
    }

    fn key(&self, idx: usize) -> FutexKey {
        self.location(idx).lock().key
    }
}

/// `FutexWaiter::slot` of a PI operation. Nothing looks one up by it.
const FUTEX_PI_SLOT: u32 = u32::MAX;

/// `FUTEX_BITSET_MATCH_ANY` — the bitset of every plain FUTEX_WAIT/WAKE.
pub(crate) const FUTEX_BITSET_MATCH_ANY: u32 = 0xffff_ffff;

/// Whether a queue entry belongs to one of the PI operations, which
/// [`crate::futex_pi`] wakes. Every other operation fails with -EINVAL when it
/// comes to such an entry, and so does a PI operation at one of the wrong kind.
enum FutexPi {
    /// A FUTEX_WAIT or the like.
    None,
    /// `futex_q::pi_state`: it waits for a PI futex.
    Locker,
    /// `futex_q::rt_waiter` and no `pi_state`: a FUTEX_WAIT_REQUEUE_PI that
    /// waits on its first futex, for a FUTEX_CMP_REQUEUE_PI to move it.
    Requeue(Arc<crate::futex_pi::RequeueWaiter>),
}

struct FutexWaiter {
    key: FutexKey,
    /// The `prio` of `futex_q::list`, the other way round: the real-time
    /// priority of the task when it began to wait, 0 for none
    /// ([`crate::futex_pi::normal_priority`]).
    priority: u8,
    tid: u64,
    slot: u32,
    waker: core::task::Waker,
    bitset: u32,
    pi: FutexPi,
    q: Option<alloc::sync::Arc<FutexQ>>,
}

impl FutexWaiter {
    fn is_pi(&self) -> bool {
        !matches!(self.pi, FutexPi::None)
    }

    fn mark_woken(&self) {
        if let Some(q) = &self.q {
            q.mark_woken((self.slot - 1) as usize);
        }
    }

    /// Handler-driven waits observe their own completion record. No remote
    /// task lookup or write to a later syscall's park deadline is needed.
    ///
    /// Benchmark variant B4 (direct handoff for handler-driven waiters):
    /// an urgent wake routes through `wake_preempt_task`, so a local,
    /// direct-eligible waiter gets the exact-cell handoff
    /// (`hint_urgent_next_on` + local urgent preempt note) instead of full
    /// executor placement. The non-urgent arm is unchanged (plain wake +
    /// generic preempt note), and the legacy park-loop arms still use
    /// `wake_one_urgent` / `wake_one`. The waiter was already
    /// `mark_woken()`ed by its dequeuer before this runs. No wake can be
    /// lost by the routing: `wake_preempt_task` publishes the wake first
    /// (`publish_owned_wake` — the same flag-set + activation staging the
    /// raw-waker path performs) and every decline of the direct handoff
    /// falls back to ordinary placement (`wake_place_and_kick`); foreign
    /// or mismatched wakers fall back to a plain wake. Compare against
    /// variant B1 (plain wake) with `perf bench futex` on hardware;
    /// selection among futex variants is by hardware measurement only.
    fn wake(self, urgent: bool) {
        if self.q.is_some() {
            if urgent {
                // `wake_preempt_task` is x86_64/aarch64-only, mirroring
                // `wake_one_inner`; other architectures keep the plain wake.
                #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
                narf_scheduler::wake_preempt_task(self.waker, self.tid);
                #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
                self.waker.wake();
            } else {
                self.waker.wake();
                narf_scheduler::stackful::note_wake_preempt(self.tid);
            }
        } else if urgent {
            wake_one_urgent(self.tid, self.waker);
        } else {
            wake_one(self.tid, self.waker);
        }
    }
}

#[inline]
fn futex_remove_woken(
    queue: &mut FutexWaitQueue,
    handle: futex_queue::Handle,
) -> Option<FutexWaiter> {
    let waiter = queue.remove(handle)?;
    waiter.mark_woken();
    Some(waiter)
}

struct FutexWaitQueue {
    entries: futex_queue::Queue<FutexWaiter>,
    policy: Option<alloc::sync::Arc<dyn crate::futex_policy::FutexWakePolicy>>,
}

impl FutexWaitQueue {
    const fn new() -> Self {
        Self {
            entries: futex_queue::Queue::new(),
            policy: None,
        }
    }

    /// `__futex_queue`: real-time tasks wait in front, by priority, and all
    /// others behind them. Equals keep the order in which they came. What takes
    /// waiters off the queue starts at the front and need not know. A change of
    /// the task's priority does not move it.
    fn queue(&mut self, waiter: FutexWaiter) -> futex_queue::Handle {
        match waiter.priority {
            0 => self.entries.push_back(waiter),
            priority => self
                .entries
                .push_before(waiter, |other| other.priority < priority),
        }
    }
}

impl core::ops::Deref for FutexWaitQueue {
    type Target = futex_queue::Queue<FutexWaiter>;
    fn deref(&self) -> &Self::Target {
        &self.entries
    }
}

impl core::ops::DerefMut for FutexWaitQueue {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.entries
    }
}

#[repr(align(64))]
struct FutexWaitBucket {
    values: narf_lib::sync::IrqSafeSpinLock<FutexWaitQueue>,
}

impl FutexWaitBucket {
    const fn new() -> Self {
        Self {
            values: narf_lib::sync::IrqSafeSpinLock::new(FutexWaitQueue::new()),
        }
    }
}

static FUTEX_WAITERS: [FutexWaitBucket; FUTEX_BUCKET_COUNT] =
    [const { FutexWaitBucket::new() }; FUTEX_BUCKET_COUNT];

/// Called only by the serialized, authorized policy installer. The registry
/// retains every custom policy, so replacing a bucket reference cannot run a
/// custom destructor under its lock. Wakes never take the registry lock.
pub(crate) fn publish_futex_wake_policy(
    policy: Option<alloc::sync::Arc<dyn crate::futex_policy::FutexWakePolicy>>,
) {
    for bucket in &FUTEX_WAITERS {
        bucket.values.lock().policy = policy.clone();
    }
}

fn futex_waiter_info(waiter: &FutexWaiter) -> crate::futex_policy::FutexWaiterInfo {
    crate::futex_policy::FutexWaiterInfo {
        task_id: waiter.tid,
        wait_index: waiter.slot.checked_sub(1).map(|index| index as usize),
    }
}

// Keep the plain scan in its caller; custom ranking must not add its call
// frame and register spills to every ordinary single wake.
#[inline(always)]
fn futex_select_waiter(
    queue: &FutexWaitQueue,
    key: FutexKey,
    bitset: u32,
) -> Option<futex_queue::Handle> {
    if let Some(policy) = &queue.policy {
        return futex_select_ranked_waiter(&queue.entries, policy.as_ref(), key, bitset);
    }
    queue
        .iter()
        .find(|(_, w)| w.key == key && w.bitset & bitset != 0)
        .map(|(handle, _)| handle)
}

#[inline(never)]
fn futex_select_ranked_waiter(
    queue: &futex_queue::Queue<FutexWaiter>,
    policy: &dyn crate::futex_policy::FutexWakePolicy,
    key: FutexKey,
    bitset: u32,
) -> Option<futex_queue::Handle> {
    let mut eligible = queue
        .iter()
        .filter(|(_, w)| w.key == key && w.bitset & bitset != 0);
    let (mut best, waiter) = eligible.next()?;
    let mut best_rank = policy.rank(futex_waiter_info(waiter));
    for (handle, waiter) in eligible {
        let rank = policy.rank(futex_waiter_info(waiter));
        if rank > best_rank {
            best = handle;
            best_rank = rank;
        }
    }
    Some(best)
}

/// Custom multi-wakes rank each eligible waiter once, then sort by rank and
/// queue position. This avoids repeated O(n) selection for each wake. The
/// default path retains its one-pass scan and existing allocation shape.
#[inline(always)]
fn futex_take_wake_waiters(
    queue: &mut FutexWaitQueue,
    key: FutexKey,
    n: u32,
    bitset: u32,
) -> (alloc::vec::Vec<FutexWaiter>, bool) {
    if n == 0 {
        return (alloc::vec::Vec::new(), false);
    }
    let (waiters, pi) = match &queue.policy {
        None => futex_take_waiters(queue, key, n, bitset),
        Some(policy) => {
            futex_take_ranked_waiters(&mut queue.entries, policy.as_ref(), key, n, bitset)
        }
    };
    for waiter in &waiters {
        waiter.mark_woken();
    }
    (waiters, pi)
}

#[inline(never)]
fn futex_take_ranked_waiters(
    queue: &mut futex_queue::Queue<FutexWaiter>,
    policy: &dyn crate::futex_policy::FutexWakePolicy,
    key: FutexKey,
    n: u32,
    bitset: u32,
) -> (alloc::vec::Vec<FutexWaiter>, bool) {
    if queue
        .iter()
        .any(|(_, waiter)| waiter.key == key && waiter.is_pi())
    {
        return (alloc::vec::Vec::new(), true);
    }
    let mut ranked: alloc::vec::Vec<_> = queue
        .iter()
        .filter(|(_, w)| w.key == key && w.bitset & bitset != 0)
        .enumerate()
        .map(|(order, (handle, waiter))| {
            (
                core::cmp::Reverse(policy.rank(futex_waiter_info(waiter))),
                order,
                handle,
            )
        })
        .collect();
    ranked.sort_unstable_by_key(|&(rank, order, _)| (rank, order));
    let waiters = ranked
        .into_iter()
        .take(n as usize)
        .map(|(_, _, handle)| queue.remove(handle).expect("ranked futex waiter"))
        .collect();
    (waiters, false)
}

#[inline]
fn futex_wait_bucket(key: FutexKey) -> &'static FutexWaitBucket {
    &FUTEX_WAITERS[futex_bucket_index(key)]
}

fn futex_drop_task_waiters(task_id: u64) {
    // Targeted: the park loop is the only registrar, it registers exactly
    // one key (the task's live `futex_uaddr`), and every non-stay exit from
    // the loop drops that key — including the seqlock retarget path, whose
    // requeue moves the entry AND the uaddr together. So at drop time every
    // registration this task can own sits under its CURRENT park key. The
    // old shape swept all 256 bucket locks per task exit; a 1000-thread
    // exit storm hammered those global locks from every CPU at once.
    let key = crate::user_task::with_user_task_ctx(task_id, |uc| {
        (
            futex_park_key(uc),
            uc.futex_block_active.load(Ordering::Acquire),
        )
    });
    // A task torn down while queued by `futex_block` (its own handler never
    // got to unqueue): its entries can sit under any key a requeue moved
    // them to, so sweep them all.
    if matches!(key, Some((_, true))) {
        for bucket in &FUTEX_WAITERS {
            bucket
                .values
                .lock()
                .retain(|w| w.tid != task_id || w.slot == FUTEX_PARK_SLOT);
        }
    }
    let key = key.map(|(k, _)| k);
    match key {
        Some(Some(key)) => futex_drop_waiter_key(key, task_id),
        // Not parked: nothing registered, nothing to sweep.
        Some(None) => {}
        // Ctx already gone (racing teardown) — conservative full sweep.
        None => {
            for bucket in &FUTEX_WAITERS {
                bucket.values.lock().retain(|w| w.tid != task_id);
            }
        }
    }
}

fn futex_has_task_waiter(task_id: u64) -> bool {
    FUTEX_WAITERS
        .iter()
        .any(|bucket| bucket.values.lock().iter().any(|(_, w)| w.tid == task_id))
}

/// Register `task_id`'s waker as parked on futex word `uaddr`. Called from
/// the user-task poll routine while a task blocks in `FUTEX_WAIT`.
pub fn futex_register_waiter(uaddr: u64, task_id: u64, waker: core::task::Waker) {
    futex_register_waiter_key(futex_key(0, uaddr), task_id, waker);
}

pub(crate) fn futex_register_waiter_key(key: FutexKey, task_id: u64, waker: core::task::Waker) {
    futex_register_waiter_key_bitset(key, task_id, waker, FUTEX_BITSET_MATCH_ANY);
}

/// [`futex_register_waiter_key`] for a `FUTEX_WAIT_BITSET` / futex2 waiter.
pub(crate) fn futex_register_waiter_key_bitset(
    key: FutexKey,
    task_id: u64,
    waker: core::task::Waker,
    bitset: u32,
) {
    futex_register_waiter_key_bitset_gen(key, task_id, waker, bitset);
}

/// [`futex_register_waiter_key_bitset`] that also snapshots the bucket
/// wake generation under the SAME bucket lock as the registration, and
/// returns it.
///
/// The snapshot is what makes the generation half of the park guard
/// atomic with visibility to wakers (Refs #2573). Every waker bumps the
/// generation BEFORE taking the bucket lock for its scan
/// (`futex_bump_counter_key`), so a bump whose scan could have missed
/// this waiter — the scan locked before the registration — is observed
/// here through the lock handoff instead of relying only on the
/// post-registration load in `futex_park_register_and_check`. The
/// converse order (registration locked first) lets the scan find the
/// waiter and fire its waker. Either way the waiter cannot sleep past
/// the wake. The caller still re-loads after registration, for
/// promptness on bumps landing between the unlock and the check; the
/// snapshot costs one atomic load under a lock already held, so the
/// uncontended paths pay nothing extra.
pub(crate) fn futex_register_waiter_key_bitset_gen(
    key: FutexKey,
    task_id: u64,
    waker: core::task::Waker,
    bitset: u32,
) -> u64 {
    let priority = crate::futex_pi::normal_priority(task_id);
    let mut queue = futex_wait_bucket(key).values.lock();
    // The legacy re-execute park identifies its registration by task rather
    // than a saved handle. Refresh it in place, preserving its position.
    let existing = queue
        .iter()
        .find(|(_, w)| w.key == key && w.tid == task_id && w.slot == FUTEX_PARK_SLOT)
        .map(|(handle, _)| handle);
    if let Some(handle) = existing {
        let waiter = queue.get_mut(handle).expect("queued futex waiter");
        waiter.waker = waker;
        waiter.bitset = bitset;
    } else {
        queue.queue(FutexWaiter {
            key,
            priority,
            tid: task_id,
            slot: FUTEX_PARK_SLOT,
            waker,
            bitset,
            pi: FutexPi::None,
            q: None,
        });
    }
    // Still under the bucket lock: the generation as of the moment this
    // registration became visible to wakers (see the doc above).
    futex_wake_counter_key(key)
}

/// Remove `task_id`'s futex waker on `uaddr` without firing it (the task
/// woke for another reason — lost-wakeup re-poll, timeout, or exit).
pub fn futex_drop_waiter(uaddr: u64, task_id: u64) {
    futex_drop_waiter_key(futex_key(0, uaddr), task_id);
}

pub(crate) fn futex_drop_waiter_key(key: FutexKey, task_id: u64) {
    let mut queue = futex_wait_bucket(key).values.lock();
    let handle = queue
        .iter()
        .find(|(_, w)| w.key == key && w.tid == task_id && w.slot == FUTEX_PARK_SLOT)
        .map(|(handle, _)| handle);
    if let Some(handle) = handle {
        queue.remove(handle);
    }
}

/// Wake up to `n` tasks parked on futex word `uaddr`. Returns the count
/// woken. Drains the wakers under the table lock, then fires them after
/// dropping it (wake() may re-enter the scheduler). Mirrors `wake_one`:
/// clears each woken task's finite sleep deadline so its re-poll falls
/// through to re-enter user mode (where musl re-checks the futex word).
fn futex_wake_waiters(uaddr: u64, n: u32) -> usize {
    futex_wake_waiters_key(futex_key(0, uaddr), n)
}

/// How many tasks have a waker registered on `key` — parked on the word.
pub(crate) fn futex_waiter_count_key(key: FutexKey) -> usize {
    futex_wait_bucket(key)
        .values
        .lock()
        .iter()
        .filter(|(_, w)| w.key == key)
        .count()
}

/// What `futex_top_waiter` finds on a key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FutexTopWaiter {
    None,
    /// One without a PI state, on a word that PI operations are used on, too: a
    /// FUTEX_WAIT, or a FUTEX_WAIT_REQUEUE_PI that has yet to be requeued.
    Plain,
    Pi,
}

/// `futex_top_waiter`: the kind of the first waiter on `key`.
pub(crate) fn futex_top_waiter(key: FutexKey) -> FutexTopWaiter {
    let queue = futex_wait_bucket(key).values.lock();
    let first = queue.iter().find(|(_, waiter)| waiter.key == key);
    match first {
        None => FutexTopWaiter::None,
        Some((_, waiter)) if matches!(waiter.pi, FutexPi::Locker) => FutexTopWaiter::Pi,
        Some(_) => FutexTopWaiter::Plain,
    }
}

/// `__futex_queue` for a PI operation of `task`.
fn futex_queue_pi_as(key: FutexKey, task: u64, pi: FutexPi) {
    let waiter = FutexWaiter {
        key,
        priority: crate::futex_pi::normal_priority(task),
        tid: task,
        slot: FUTEX_PI_SLOT,
        waker: core::task::Waker::noop().clone(),
        bitset: FUTEX_BITSET_MATCH_ANY,
        pi,
        q: None,
    };
    futex_wait_bucket(key).values.lock().queue(waiter);
}

/// [`futex_queue_pi_as`] for a `task` that waits for the PI futex `key`.
pub(crate) fn futex_queue_pi(key: FutexKey, task: u64) {
    futex_queue_pi_as(key, task, FutexPi::Locker);
}

/// [`futex_queue_pi_as`] for a FUTEX_WAIT_REQUEUE_PI on its first futex.
pub(crate) fn futex_queue_requeue_pi(
    key: FutexKey,
    task: u64,
    waiter: Arc<crate::futex_pi::RequeueWaiter>,
) {
    futex_queue_pi_as(key, task, FutexPi::Requeue(waiter));
}

fn futex_find_pi(queue: &FutexWaitQueue, key: FutexKey, task: u64) -> Option<futex_queue::Handle> {
    let mut waiters = queue.iter();
    let entry = waiters.find(|(_, w)| w.is_pi() && w.key == key && w.tid == task);
    entry.map(|(handle, _)| handle)
}

/// `futex_unqueue_pi`: undo [`futex_queue_pi`] or [`futex_queue_requeue_pi`].
pub(crate) fn futex_unqueue_pi(key: FutexKey, task: u64) {
    let mut queue = futex_wait_bucket(key).values.lock();
    let handle = futex_find_pi(&queue, key, task);
    let waiter = handle.and_then(|handle| queue.remove(handle));
    drop(queue);
    drop(waiter);
}

/// `requeue_futex`: the FUTEX_WAIT_REQUEUE_PI of `task` on `key` waits for the PI
/// futex `key2` from now on. Nothing happens if the executor dropped it.
pub(crate) fn futex_requeue_pi(key: FutexKey, key2: FutexKey, task: u64) {
    let mut queue = futex_wait_bucket(key).values.lock();
    let Some(handle) = futex_find_pi(&queue, key, task) else {
        return;
    };
    let same_bucket = futex_bucket_index(key) == futex_bucket_index(key2);
    let before = if same_bucket {
        // As in [`futex_requeue_same_bucket`].
        let waiter = queue.get_mut(handle).expect("futex queue link");
        waiter.key = key2;
        let before = core::mem::replace(&mut waiter.pi, FutexPi::Locker);
        queue.renew_arrival(handle);
        drop(queue);
        before
    } else {
        let mut waiter = queue.remove(handle).expect("futex queue link");
        drop(queue);
        waiter.key = key2;
        let before = core::mem::replace(&mut waiter.pi, FutexPi::Locker);
        futex_wait_bucket(key2).values.lock().queue(waiter);
        before
    };
    // Perhaps the last use of the [`RequeueWaiter`], so not under the lock.
    //
    // [`RequeueWaiter`]: crate::futex_pi::RequeueWaiter
    drop(before);
}

/// How many waiters have arrived at `key`'s bucket so far.
pub(crate) fn futex_arrivals(key: FutexKey) -> u64 {
    futex_wait_bucket(key).values.lock().arrivals()
}

/// The next waiter that a FUTEX_CMP_REQUEUE_PI on `key` has to move, of those
/// that were there at `arrivals` ([`futex_arrivals`]). `Err(EINVAL)` if that is
/// not a FUTEX_WAIT_REQUEUE_PI on its first futex.
pub(crate) fn futex_next_requeue_pi(
    key: FutexKey,
    arrivals: u64,
) -> Result<Option<Arc<crate::futex_pi::RequeueWaiter>>, i64> {
    let queue = futex_wait_bucket(key).values.lock();
    let mut waiters = queue.iter();
    match waiters.find(|(handle, w)| w.key == key && queue.arrived_by(*handle, arrivals)) {
        None => Ok(None),
        Some((
            _,
            FutexWaiter {
                pi: FutexPi::Requeue(waiter),
                ..
            },
        )) => Ok(Some(waiter.clone())),
        Some(_) => Err(EINVAL),
    }
}

pub(crate) fn futex_wake_waiters_key(key: FutexKey, n: u32) -> usize {
    futex_wake_waiters_key_bitset(key, n, FUTEX_BITSET_MATCH_ANY)
}

/// `kernel/futex/waitwake.c::futex_wake`: wake up to `n` waiters on `key`
/// whose bitset intersects `bitset`. A non-matching waiter is skipped — it
/// stays queued and does not count toward `n` — and the return value is the
/// number actually woken.
pub(crate) fn futex_wake_waiters_key_bitset(key: FutexKey, n: u32, bitset: u32) -> usize {
    futex_wake_checked(key, n, bitset).unwrap_or(0)
}

/// [`futex_wake_waiters_key_bitset`] for a system call: `Err(EINVAL)` if it came
/// to a waiter of a PI operation before it had woken `n`. Those it did wake stay
/// woken.
pub(crate) fn futex_wake_checked(key: FutexKey, n: u32, bitset: u32) -> Result<usize, i64> {
    // Keep the single-wake path allocation-free. A bucket scan follows direct
    // slot links; once selected, removal is O(1), independent of task IDs.
    if n == 1 {
        let waiter = {
            let mut queue = futex_wait_bucket(key).values.lock();
            let Some(handle) = futex_select_waiter(&queue, key, bitset) else {
                return Ok(0);
            };
            if queue.get(handle).is_some_and(|waiter| waiter.is_pi()) {
                return Err(EINVAL);
            }
            futex_remove_woken(&mut queue, handle)
        };
        if let Some(waiter) = waiter {
            waiter.wake(true);
            return Ok(1);
        }
        return Ok(0);
    }
    let (drained, pi) = {
        let mut queue = futex_wait_bucket(key).values.lock();
        futex_take_wake_waiters(&mut queue, key, n, bitset)
    };
    let count = drained.len();
    // Broadcast wakes spread across owners instead of forming a serial chain
    // of urgent handoffs on the waker's CPU. Never call the scheduler locked.
    for waiter in drained {
        waiter.wake(false);
    }
    if pi {
        Err(EINVAL)
    } else {
        Ok(count)
    }
}

/// Wake ONE waiter on `key` with a NON-urgent (spread) wake. The urgent
/// single-wake above direct-handoffs the wakee onto the CALLER's CPU — right
/// for a mutex/condvar handoff where the waker is about to block, wrong for
/// the exit-path clear_child_tid wake: there the wakee is the NEXT exiting
/// thread (musl parks every exiter on the global `__thread_list_lock`), and
/// a direct handoff makes it wait behind THIS task's remaining teardown
/// (rusage, zombie flip, observers, stack/slot release) — serializing a
/// 1000-thread exit storm at concurrency 1.0 across 16 CPUs. A plain wake
/// places the wakee on another CPU so its exit critical section overlaps
/// our post-wake teardown, the Linux `mm_release` shape.
pub(crate) fn futex_wake_one_key_spread(key: FutexKey) -> usize {
    let waiter = {
        let mut queue = futex_wait_bucket(key).values.lock();
        let handle = futex_select_waiter(&queue, key, FUTEX_BITSET_MATCH_ANY)
            .filter(|&handle| queue.get(handle).is_some_and(|waiter| !waiter.is_pi()));
        handle.and_then(|h| futex_remove_woken(&mut queue, h))
    };
    if let Some(waiter) = waiter {
        waiter.wake(false);
        return 1;
    }
    0
}

/// `FUTEX_REQUEUE`/`FUTEX_CMP_REQUEUE` core: wake up to `n_wake` waiters on
/// `uaddr`, then MOVE up to `n_move` of the remaining waiters onto
/// `uaddr2`'s wait queue without firing their wakers (Linux
/// `futex_requeue`). Returns `(woken, moved)`.
///
/// The queue move holds the source and destination bucket locks in ascending
/// bucket order. After the move — with both locks DROPPED — each mover's park
/// state is retargeted to the destination
/// word: `futex_park_gen` is set to a destination-generation snapshot
/// taken BEFORE the queue move (so a `FUTEX_WAKE(uaddr2)` racing the move
/// bumps past the snapshot and the waiter's gen guard fires), then
/// `futex_uaddr`/`futex_val` flip to the destination word and `new_val`
/// (the caller-sampled current `*uaddr2`). A backstop re-poll that
/// interleaves anywhere in this window is caught by the park loop's word
/// re-validation (`futex_park_should_stay`): the source word was already
/// rewritten by the userspace caller (musl stores the barrier word before
/// issuing the requeue), so a stale-state re-check proceeds to userspace
/// and re-evaluates there — a bounded spurious wake, never a lost one.
fn futex_requeue_waiters(
    uaddr: u64,
    uaddr2: u64,
    n_wake: u32,
    n_move: u32,
    new_val: u32,
) -> (usize, usize) {
    futex_requeue_waiters_keyed(
        futex_key(0, uaddr),
        futex_key(0, uaddr2),
        uaddr2,
        n_wake,
        n_move,
        new_val,
    )
    .unwrap_or((0, 0))
}

/// Take up to `n` waiters off `key`, and say whether one of a PI operation was in
/// the way of more.
fn futex_take_waiters(
    queue: &mut FutexWaitQueue,
    key: FutexKey,
    n: u32,
    bitset: u32,
) -> (alloc::vec::Vec<FutexWaiter>, bool) {
    let mut movers = alloc::vec::Vec::new();
    let mut next = queue.front();
    while movers.len() < n as usize {
        let Some(handle) = next else { break };
        next = queue.next(handle);
        let waiter = queue.get(handle).expect("futex queue link");
        if waiter.key == key && waiter.is_pi() {
            return (movers, true);
        }
        if waiter.key == key && waiter.bitset & bitset != 0 {
            movers.push(queue.remove(handle).expect("futex queue link"));
        }
    }
    (movers, false)
}

/// Publish the new location under both bucket locks before unqueue can
/// observe it. A legacy registration is retargeted outside the bucket locks.
fn futex_retarget_waiter(
    waiter: &FutexWaiter,
    handle: futex_queue::Handle,
    retarget: &mut alloc::vec::Vec<u64>,
) {
    match &waiter.q {
        Some(q) => {
            *q.location((waiter.slot - 1) as usize).lock() = FutexLocation {
                key: waiter.key,
                handle: Some(handle),
            }
        }
        None => retarget.push(waiter.tid),
    }
}

fn futex_insert_waiters(
    queue: &mut FutexWaitQueue,
    key: FutexKey,
    movers: alloc::vec::Vec<FutexWaiter>,
) -> (usize, alloc::vec::Vec<u64>) {
    let moved = movers.len();
    let mut retarget = alloc::vec::Vec::new();
    for mut waiter in movers {
        waiter.key = key;
        let duplicate = futex_legacy_duplicate(queue, &waiter);
        let handle = if let Some(handle) = duplicate {
            futex_replace_duplicate(queue, handle, waiter);
            handle
        } else {
            queue.queue(waiter)
        };
        futex_retarget_waiter(
            queue.get(handle).expect("futex queue link"),
            handle,
            &mut retarget,
        );
    }
    (moved, retarget)
}

/// A stale park-loop refresh racing requeue can register the same task under
/// both keys. Keep the old map's one-registration-per-task/key rule for that
/// legacy path. Handler-driven waits carry distinct handles and need no scan.
fn futex_legacy_duplicate(
    queue: &FutexWaitQueue,
    waiter: &FutexWaiter,
) -> Option<futex_queue::Handle> {
    if waiter.slot != FUTEX_PARK_SLOT {
        return None;
    }
    queue
        .iter()
        .find(|(_, w)| w.key == waiter.key && w.tid == waiter.tid && w.slot == FUTEX_PARK_SLOT)
        .map(|(handle, _)| handle)
}

/// `waiter` takes the place of its task's other registration. That goes with the
/// priority which it was queued by.
fn futex_replace_duplicate(
    queue: &mut FutexWaitQueue,
    handle: futex_queue::Handle,
    waiter: FutexWaiter,
) {
    let other = queue.get_mut(handle).expect("legacy futex registration");
    *other = FutexWaiter {
        priority: other.priority,
        ..waiter
    };
}

/// Linux keeps a node in place when both keys hash to the same bucket.
/// This also prevents requeue-to-self from rotating the queue.
fn futex_requeue_same_bucket(
    queue: &mut FutexWaitQueue,
    key: FutexKey,
    key2: FutexKey,
    n: u32,
) -> (usize, alloc::vec::Vec<u64>, bool) {
    let mut moved = 0;
    let mut retarget = alloc::vec::Vec::new();
    let mut next = queue.front();
    while moved < n as usize {
        let Some(handle) = next else { break };
        next = queue.next(handle);
        let waiter = queue.get(handle).expect("futex queue link");
        if waiter.key != key {
            continue;
        }
        if waiter.is_pi() {
            return (moved, retarget, true);
        }
        // Find a destination duplicate before changing this entry's key,
        // so a requeue to the same key remains a positional no-op.
        let duplicate = if key != key2 {
            let waiter = queue.get(handle).expect("futex queue link");
            if waiter.slot == FUTEX_PARK_SLOT {
                queue
                    .iter()
                    .find(|(_, w)| {
                        w.key == key2 && w.tid == waiter.tid && w.slot == FUTEX_PARK_SLOT
                    })
                    .map(|(handle, _)| handle)
            } else {
                None
            }
        } else {
            None
        };
        let target = if let Some(target) = duplicate {
            let mut waiter = queue.remove(handle).expect("futex queue link");
            waiter.key = key2;
            futex_replace_duplicate(queue, target, waiter);
            target
        } else {
            queue.get_mut(handle).expect("futex queue link").key = key2;
            if key != key2 {
                queue.renew_arrival(handle);
            }
            handle
        };
        futex_retarget_waiter(
            queue.get(target).expect("futex queue link"),
            target,
            &mut retarget,
        );
        moved += 1;
    }
    (moved, retarget, false)
}

pub(crate) fn futex_requeue_waiters_keyed(
    key: FutexKey,
    key2: FutexKey,
    uaddr2: u64,
    n_wake: u32,
    n_move: u32,
    new_val: u32,
) -> Result<(usize, usize), i64> {
    // Wake side first, exactly like FUTEX_WAKE: bump the source generation
    // (so a waiter racing its park registration re-checks), then pop + fire.
    futex_bump_counter_key(key);
    let woken = futex_wake_checked(key, n_wake, FUTEX_BITSET_MATCH_ANY)?;
    if n_move == 0 {
        return Ok((woken, 0));
    }
    // Destination-generation snapshot BEFORE the queue move (see above).
    let gen2 = futex_wake_counter_key(key2);
    let source_bucket = futex_bucket_index(key);
    let destination_bucket = futex_bucket_index(key2);
    let (moved, retarget, pi) = if source_bucket == destination_bucket {
        let mut values = FUTEX_WAITERS[source_bucket].values.lock();
        futex_requeue_same_bucket(&mut values, key, key2, n_move)
    } else if source_bucket < destination_bucket {
        // A total bucket order makes opposite-direction concurrent requeues
        // deadlock-free.
        let mut source = FUTEX_WAITERS[source_bucket].values.lock();
        let mut destination = FUTEX_WAITERS[destination_bucket].values.lock_nested(1);
        let (movers, pi) = futex_take_waiters(&mut source, key, n_move, FUTEX_BITSET_MATCH_ANY);
        let (moved, retarget) = futex_insert_waiters(&mut destination, key2, movers);
        (moved, retarget, pi)
    } else {
        let mut destination = FUTEX_WAITERS[destination_bucket].values.lock();
        let mut source = FUTEX_WAITERS[source_bucket].values.lock_nested(1);
        let (movers, pi) = futex_take_waiters(&mut source, key, n_move, FUTEX_BITSET_MATCH_ANY);
        let (moved, retarget) = futex_insert_waiters(&mut destination, key2, movers);
        (moved, retarget, pi)
    };
    // Retarget each mover's park state OUTSIDE the table lock (the task
    // registry lock in with_user_task_ctx must never nest inside it).
    // Seqlocked against the mover's own park loop: bump to odd, store the
    // four target fields, bump to even. A re-poll racing this window used
    // to load the OLD word, register on its queue after the map entry had
    // already moved here, and — an untimed FUTEX_WAIT arms no backstop
    // timer — strand forever while every wake landed on the new key (the
    // stress-ng --pthread 0.33x collapse: musl's condvar broadcast limped
    // from strand to backstop instead of chaining wakes). The park loop
    // re-validates the sequence after registering and turns any movement
    // into a spurious return; musl re-checks the word in userspace.
    for tid in &retarget {
        crate::user_task::with_user_task_ctx(*tid, |uc| {
            uc.futex_park_seq.fetch_add(1, Ordering::AcqRel);
            uc.futex_park_gen.store(gen2, Ordering::Release);
            uc.futex_val.store(new_val, Ordering::Release);
            // The mover keeps its bitset (`requeue_futex` moves the whole
            // futex_q) but takes key2's object and node.
            let (_, bitset) = futex_park_key_parts(uc, 1);
            futex_park_store_key(uc, key2, bitset);
            // NOTE: `uaddr2` is the REQUEUER's address of the destination
            // word. For an object key a mover in another process may map
            // that object elsewhere, so its word re-validation can read the
            // wrong address — which only ever yields a spurious return
            // (POSIX-permitted; libc re-checks the word), never a lost wake:
            // the queue entry itself sits under key2.
            uc.futex_uaddr.store(uaddr2, Ordering::Release);
            uc.futex_park_seq.fetch_add(1, Ordering::Release);
        });
    }
    // "FUTEX_WAIT_REQUEUE_PI and FUTEX_CMP_REQUEUE_PI should always be paired
    // with each other and no other futex ops. We should never be requeueing a
    // futex_q with a pi_state, which is awaiting a futex_unlock_pi()." What was
    // moved before it stays moved.
    if pi {
        Err(EINVAL)
    } else {
        Ok((woken, moved))
    }
}

/// Read the 4-byte futex word at user address `uaddr` in the CURRENT
/// address space. `None` on fault/unmapped. Used by `FUTEX_CMP_REQUEUE`'s
/// `*uaddr == val3` check and by the park loop's word re-validation.
pub(crate) fn futex_read_user_word(uaddr: u64) -> Option<u32> {
    if uaddr == 0 {
        return None;
    }
    let mut b = [0u8; 4];
    // SAFETY: copy_from_user range-validates the user pointer and
    // SMAP-brackets the read.
    if unsafe { copy_from_user(&mut b, uaddr) }.is_ok() {
        Some(u32::from_ne_bytes(b))
    } else {
        None
    }
}

/// Outcome of [`futex_park_register_and_check`]: what the park loop should
/// do about the task's futex wait, if any.
pub(crate) enum FutexParkCheck {
    /// No futex park is active (`futex_uaddr == 0`) — fall through to the
    /// other park sources.
    NotWaiting,
    /// Registered on the (seqlock-validated) word's wait queue and the wait
    /// still holds — keep parking.
    Stay,
    /// A wake landed, the word changed, or a `FUTEX_REQUEUE` retarget raced
    /// the registration: the park fields are cleared and any stale queue
    /// entry dropped. The caller must return control to userspace as a
    /// (possibly spurious) futex wake — musl re-checks the word.
    Wake,
}

/// The single home of the futex park-target seqlock protocol shared by both
/// park loops (the own-stack loop and `UserTaskFuture::poll`): snapshot
/// `futex_park_seq`, load the target fields, register on the word's wait
/// queue, then re-validate the sequence. An odd snapshot or any movement
/// across the load→register window means a `FUTEX_REQUEUE` was mid-retarget
/// — the just-inserted entry may name the stale word, so it is dropped and
/// the wait resolves as a spurious wake. Keeping this in one function keeps
/// the ordering invariant (seq before fields; re-check after register) from
/// drifting between the two call sites.
///
/// The stay decision additionally requires BOTH generation reads to be
/// unmoved: the snapshot taken under the bucket lock during registration
/// (`futex_register_waiter_key_bitset_gen`) and the post-registration
/// load. The snapshot is exact by construction — a bump whose scan could
/// have missed the waiter is observed through the lock handoff — while
/// the post-registration load catches bumps landing between the unlock
/// and the check promptly (Refs #2573).
pub(crate) fn futex_park_register_and_check(
    uc: &crate::user_task::UserTaskCtx,
    task_id: u64,
    waker: &core::task::Waker,
) -> FutexParkCheck {
    let clear = |uc: &crate::user_task::UserTaskCtx| {
        uc.sleep_deadline_ns.store(0, Ordering::Release);
        uc.futex_uaddr.store(0, Ordering::Release);
        uc.futex_namespace.store(0, Ordering::Release);
    };
    let seq_before = uc.futex_park_seq.load(Ordering::Acquire);
    let fu = uc.futex_uaddr.load(Ordering::Acquire);
    if fu == 0 {
        return FutexParkCheck::NotWaiting;
    }
    if seq_before & 1 != 0 {
        // Retarget in flight: the fields are mid-rewrite.
        clear(uc);
        return FutexParkCheck::Wake;
    }
    let (key, bitset) = futex_park_key_parts(uc, fu);
    let gen_at_reg = futex_register_waiter_key_bitset_gen(key, task_id, waker.clone(), bitset);
    if uc.futex_park_seq.load(Ordering::Acquire) != seq_before {
        // A requeue retargeted us between the field loads and the
        // registration — the entry we just inserted names the stale word.
        futex_drop_waiter_key(key, task_id);
        clear(uc);
        return FutexParkCheck::Wake;
    }
    let park_gen = uc.futex_park_gen.load(Ordering::Acquire);
    // BOTH generation reads must be unmoved: the under-lock snapshot
    // (exact by construction — a bump whose scan could have missed the
    // registration is observed through the lock handoff) and the
    // post-registration load (promptness for bumps landing between the
    // registration and this check). Either one moving means a wake
    // raced the park; the word check below is the second half.
    let stay = gen_at_reg == park_gen
        && futex_park_should_stay(
            futex_gen_key(key),
            park_gen,
            futex_read_user_word(fu),
            uc.futex_val.load(Ordering::Acquire),
        );
    if stay {
        FutexParkCheck::Stay
    } else {
        futex_drop_waiter_key(key, task_id);
        clear(uc);
        FutexParkCheck::Wake
    }
}

/// Decide whether a parked `FUTEX_WAIT` should STAY parked on its next
/// park-loop re-check (the ~10 ms wheel-backstop re-poll): only while BOTH
/// no `FUTEX_WAKE` generation has landed on the bucket (`gen_now ==
/// park_gen`) AND the futex word itself still holds the value the waiter
/// parked on (`word_now == Some(expected)`).
///
/// The word re-validation is the load-bearing half. Futex protocols may
/// change the word WITHOUT a wake on the old word — musl's
/// `unlock_requeue` stores the barrier word and then only requeues; a
/// robust-futex owner death rewrites the word; any PI/handoff scheme does
/// the same — and Linux waiters tolerate that because every spurious
/// return re-checks the word in userspace. NARF's own-stack park loop
/// swallows the backstop wake INSIDE the kernel, so before this check a
/// silently-rewritten word meant the waiter re-parked forever on a word
/// nobody would ever wake again — the permanent variant of the SMP strand
/// (`condbcast_smoke`). An unreadable word (`None` — AS torn down,
/// unmapped) also proceeds: never re-park on memory we cannot re-check.
pub(crate) fn futex_park_should_stay(
    gen_now: u64,
    park_gen: u64,
    word_now: Option<u32>,
    expected: u32,
) -> bool {
    gen_now == park_gen && word_now == Some(expected)
}

/// Test-only accessor for the futex wake counter — Wave-65 smokes
/// observe CLONE_CHILD_CLEARTID's exit-side futex wake by reading
/// this counter before/after the exit notification.
#[doc(hidden)]
pub fn __test_futex_wake_counter(uaddr: u64) -> u64 {
    futex_wake_counter(uaddr)
}

/// Test-only accessor for a private futex namespace's wake counter.
#[doc(hidden)]
pub fn __test_futex_wake_counter_scoped(namespace: u64, uaddr: u64) -> u64 {
    futex_wake_counter_key(futex_key(namespace, uaddr))
}

/// Test-only: register a waiter / requeue / count parked waiters, so the
/// kernel-test suite can pin the FUTEX_REQUEUE queue-move semantics
/// without a user address space.
#[doc(hidden)]
pub fn __test_futex_requeue(uaddr: u64, uaddr2: u64, n_wake: u32, n_move: u32) -> (usize, usize) {
    futex_requeue_waiters(uaddr, uaddr2, n_wake, n_move, 0)
}

/// Test hook: expose only bucket identity so the requeue smoke can guarantee
/// it exercises the ordered two-bucket path.
#[doc(hidden)]
pub fn __test_futex_bucket_index(namespace: u64, uaddr: u64) -> usize {
    futex_bucket_index(futex_key(namespace, uaddr))
}

#[doc(hidden)]
pub fn __test_futex_waiter_count(uaddr: u64) -> usize {
    futex_waiter_count_key(futex_key(0, uaddr))
}

#[doc(hidden)]
pub fn __test_futex_current_bucket_index(private: bool, uaddr: u64) -> Result<usize, i64> {
    get_futex_key(private, uaddr).map(futex_bucket_index)
}

#[doc(hidden)]
pub fn __test_futex_register_waiter_scoped(
    namespace: u64,
    uaddr: u64,
    task_id: u64,
    waker: core::task::Waker,
) {
    futex_register_waiter_key(futex_key(namespace, uaddr), task_id, waker);
}

/// Test-only: queue `task_id` on `uaddr` exactly as a parked `FUTEX_WAIT`
/// (or `FUTEX_WAIT_BITSET` with `bitset`) from the CURRENT address space
/// would — the key comes from the same `get_futex_key` funnel the syscall
/// uses. The kernel-test harness has no yield hook, so a real `FUTEX_WAIT`
/// returns synchronously without queueing; this is the queueing half of it.
#[doc(hidden)]
pub fn __test_futex_register_current(
    private: bool,
    uaddr: u64,
    bitset: u32,
    task_id: u64,
    waker: core::task::Waker,
) -> Result<(), i64> {
    let key = get_futex_key(private, uaddr)?;
    futex_register_waiter_key_bitset(key, task_id, waker, bitset);
    Ok(())
}

/// Test-only twin of [`__test_futex_register_current`]: unqueue `task_id`.
#[doc(hidden)]
pub fn __test_futex_drop_current(private: bool, uaddr: u64, task_id: u64) {
    if let Ok(key) = get_futex_key(private, uaddr) {
        futex_drop_waiter_key(key, task_id);
    }
}

#[doc(hidden)]
pub fn __test_futex_wake_scoped(namespace: u64, uaddr: u64, n: u32) -> usize {
    let key = futex_key(namespace, uaddr);
    futex_bump_counter_key(key);
    futex_wake_waiters_key(key, n)
}

/// Watchdog probe: is `tid`'s waker actually registered in the wait queue
/// for `(namespace, uaddr)`? A task claiming (via `futex_uaddr`) to be
/// blocked on a word while absent from its queue can never receive a
/// `FUTEX_WAKE` — the lost-waiter signature the park census looks for.
pub fn dbg_futex_waiter_registered(namespace: u64, uaddr: u64, tid: u64) -> bool {
    let key = futex_key(namespace, uaddr);
    futex_wait_bucket(key)
        .values
        .lock()
        .iter()
        .any(|(_, w)| w.key == key && w.tid == tid)
}

/// Fatal-path futex snapshot: `(bucket_generation_hint, registered_waiters)`.
///
/// Exact for mm-scoped keys only. A shared op on a `MAP_SHARED` object is
/// keyed by `(object, offset)` (see `futex_park_key`), which `(namespace,
/// uaddr)` cannot name, so for those parks this reports the empty mm key.
pub fn dbg_futex_state(namespace: u64, uaddr: u64) -> (u64, usize) {
    let key = futex_key(namespace, uaddr);
    let generation = futex_wake_counter_key(key);
    let waiters = futex_waiter_count_key(key);
    (generation, waiters)
}

/// Test-only FUTEX_WAKE equivalent (gen bump + pop-and-fire), so tests can
/// drive the wake side of the wait queue without a TrapContext.
#[doc(hidden)]
pub fn futex_wake_waiters_for_test(uaddr: u64, n: u32) -> usize {
    futex_bump_counter(uaddr);
    futex_wake_waiters(uaddr, n)
}

/// One futex word of a [`futex_block`] wait: its key, its user address,
/// the value the caller expects there, and the waiter's bitset.
pub(crate) struct FutexWaitWord {
    pub(crate) key: FutexKey,
    pub(crate) uaddr: u64,
    pub(crate) val: u32,
    pub(crate) bitset: u32,
}

/// How a [`futex_block`] wait ended.
pub(crate) enum FutexBlock {
    /// A wake dequeued entry `i` — the highest such index, as
    /// `futex_unqueue_multiple` reports it. A plain wait returns 0.
    Woken(usize),
    /// The wait did not happen or ran out: `EAGAIN` (a word moved before it
    /// could be queued), `EFAULT`, or `ETIMEDOUT` (the deadline passed with
    /// no wake). Positive errno.
    Errno(i64),
    /// A signal is pending (`-ERESTARTSYS` in `__futex_wait`). The caller
    /// picks the restart semantics and rewinds via [`restart_interrupted_syscall`].
    Interrupted,
    /// No own-stack executor to park on (the in-kernel test harness, or the
    /// legacy longjmp model): the caller falls back to its re-check park.
    NoExecutor,
}

/// Linux `futex_queue`: queue entry `idx` of `q` under `key` as
/// `(tid, idx + 1)`.
fn futex_queue(
    key: FutexKey,
    tid: u64,
    idx: usize,
    waker: core::task::Waker,
    bitset: u32,
    q: &alloc::sync::Arc<FutexQ>,
) {
    let priority = crate::futex_pi::normal_priority(tid);
    let mut queue = futex_wait_bucket(key).values.lock();
    let mut location = q.location(idx).lock();
    assert_eq!(location.key, key);
    if let Some(waiter) = location.handle.and_then(|h| queue.get_mut(h)) {
        // Refreshing the same registration retains its queue position.
        assert_eq!(waiter.tid, tid);
        waiter.waker = waker;
        waiter.bitset = bitset;
        return;
    }
    q.entry(idx).woken.store(false, Ordering::Relaxed);
    location.handle = Some(queue.queue(FutexWaiter {
        key,
        priority,
        tid,
        slot: idx as u32 + 1,
        waker,
        bitset,
        pi: FutexPi::None,
        q: Some(q.clone()),
    }));
}

/// Linux futex_unqueue: remove a known waiter in O(1). A wake removes the
/// slot first; its generation prevents a later reuse from looking queued.
/// Requeue publishes a new location under both buckets; retry if it moved
/// between reading the location and acquiring its bucket lock.
fn futex_unqueue(q: &FutexQ, idx: usize, _tid: u64) -> bool {
    if q.entry(idx).woken.load(Ordering::Acquire) {
        return false;
    }
    loop {
        let before = *q.location(idx).lock();
        let mut queue = futex_wait_bucket(before.key).values.lock();
        let mut location = q.location(idx).lock();
        if *location != before {
            continue;
        }
        return location
            .handle
            .take()
            .is_some_and(|handle| queue.remove(handle).is_some());
    }
}

/// Test-only queue state over mm-scoped (namespace 0) words.
#[doc(hidden)]
pub fn __test_futex_q_new(uaddrs: &[u64]) -> alloc::sync::Arc<FutexQ> {
    alloc::sync::Arc::new(FutexQ::new(uaddrs.iter().map(|&u| futex_key(0, u))))
}

/// Test-only [`futex_queue`] of entry `idx` of `q` under its current key.
#[doc(hidden)]
pub fn __test_futex_q_queue(
    q: &alloc::sync::Arc<FutexQ>,
    idx: usize,
    tid: u64,
    waker: core::task::Waker,
) {
    futex_queue(q.key(idx), tid, idx, waker, FUTEX_BITSET_MATCH_ANY, q);
}

/// Test-only [`futex_unqueue_multiple`]: `Some(i)` = entry `i` was woken.
#[doc(hidden)]
pub fn __test_futex_q_unqueue(q: &FutexQ, n: usize, tid: u64) -> Option<usize> {
    futex_unqueue_multiple(q, n, tid)
}

/// Test-only: does `q`'s entry `idx` now name the mm-scoped word `uaddr`?
#[doc(hidden)]
pub fn __test_futex_q_names(q: &FutexQ, idx: usize, uaddr: u64) -> bool {
    q.key(idx) == futex_key(0, uaddr)
}

/// Linux `futex_unqueue_multiple`: unqueue entries `0..n`, returning the
/// highest index a wake had already dequeued.
fn futex_unqueue_multiple(q: &FutexQ, n: usize, tid: u64) -> Option<usize> {
    let mut woken = None;
    for idx in 0..n {
        if !futex_unqueue(q, idx, tid) {
            woken = Some(idx);
        }
    }
    woken
}

/// The shared wait of FUTEX_WAIT / FUTEX_WAIT_BITSET, futex2 `futex_wait`
/// and `futex_waitv`: Linux `__futex_wait` / `futex_wait_multiple`, driven
/// from the syscall handler on the task's own kernel stack.
///
///   setup     — for each word in order (`futex_wait_multiple_setup`): read
///               it, `-EAGAIN` if it is not the expected value, queue it.
///               A failure unqueues what was queued; if one of those had
///               already been woken, that wake wins and its index returns.
///   wait      — park until a wake, the deadline, or a signal. A deadline
///               already passed does not park (`futex_do_wait` skips
///               `schedule()`), but the setup above still ran first, so a
///               moved word is `-EAGAIN`, never `-ETIMEDOUT`.
///   unqueue   — woken ⇒ `Woken`, however the wait ended; else deadline
///               passed ⇒ `ETIMEDOUT`; else a signal ⇒ `Interrupted`; else a
///               spurious wakeup ⇒ the whole wait again from setup, exactly
///               as `__futex_wait`'s `goto retry`.
///
/// No bounded park and no "spurious 0": an untimed wait blocks until one of
/// those three things happens, as on Linux.
///
/// Lost wakes. Linux makes `futex_wait_setup`'s read-and-queue atomic with
/// the hash-bucket lock. Here the read cannot be under a spinlock (a user
/// read may fault), so the bucket wake generation stands in for it:
///
///   waiter: g = gen(K); v = *uaddr; v == val ⇒ queue(K); gen(K) != g ⇒
///           re-read *uaddr, and a moved word is a setup failure.
///   waker:  *uaddr = new (userspace); bump gen(K); dequeue under the bucket
///           lock; publish completion, then fire the waker.
///
/// A waker whose dequeue runs after our queue (bucket-lock order) finds the
/// entry. One whose dequeue ran before our queue bumped `gen(K)` before it,
/// so our post-queue generation read (which follows our queue, which follows
/// its dequeue) sees the bump — and its word store, which preceded the bump,
/// is visible to the re-read: a changed word fails the setup, an unchanged
/// one means it is still safe to wait. A colliding key's wake can also advance
/// the hint: it triggers only this re-read, never a successful wait or an
/// unrelated dequeue. The completion record is initialized before queueing;
/// a wake that beats the park is observed by the park loop, and one that
/// lands after the park fires the parked task's own waker. Only the sleeper
/// clears its deadline, so a delayed notification cannot end a newer wait.
pub(crate) fn futex_block(
    ctx: &mut dyn TrapContext,
    words: &[FutexWaitWord],
    deadline: Option<SleepTarget>,
) -> FutexBlock {
    // Fast-fail BEFORE the wait machinery: the setup loop below fails the
    // wait with the same errno when the first word already moved
    // (`-EAGAIN`) or is unreadable (`-EFAULT`), and the legacy fallback
    // reports the same errno from the same seqlock read — so deciding here
    // changes no outcome. What it skips is the whole setup prefix the
    // failing path never needed: the `FutexQ` cache touch, the entry
    // location lock, and the queue registration. A passing word still goes
    // through the loop, which takes its own fresh seqlock snapshot before
    // queueing (the lost-wake protocol is unchanged).
    if let Some(w) = words.first() {
        match futex_wait_seqlock_read_key(w.key, || futex_read_user_word(w.uaddr)) {
            None => return FutexBlock::Errno(EFAULT),
            Some((_, current)) if current != w.val => return FutexBlock::Errno(EAGAIN),
            Some(_) => {}
        }
    }
    if !narf_scheduler::stackful::user_own_stack_enabled() {
        return FutexBlock::NoExecutor;
    }
    let Some(uctx) = crate::user_task::current_user_task() else {
        return FutexBlock::NoExecutor;
    };
    if narf_scheduler::stackful::current_stackful_waker().is_none() {
        return FutexBlock::NoExecutor;
    }
    // SAFETY: the in-flight task's poller-pinned ctx, live for this trap.
    let uc = unsafe { &*uctx };
    let tid = current_task_id();
    let q = if words.len() == 1 {
        FutexQ::single_cached(&uc.futex_wait_cache, words[0].key)
    } else {
        Arc::new(FutexQ::new(words.iter().map(|w| w.key)))
    };
    let finish = |uc: &crate::user_task::UserTaskCtx| {
        uc.sleep_deadline_ns.store(0, Ordering::Release);
        uc.futex_block_active.store(false, Ordering::Release);
    };
    loop {
        let Some(waker) = narf_scheduler::stackful::current_stackful_waker() else {
            finish(uc);
            return FutexBlock::NoExecutor;
        };
        // None of the park loop's own futex bookkeeping: this wait queues
        // and unqueues its entries itself.
        uc.futex_uaddr.store(0, Ordering::Release);
        uc.futex_namespace.store(0, Ordering::Release);
        // Before the first queue — see "Lost wakes" above.
        park_until(uc, deadline);
        uc.futex_block_active.store(true, Ordering::Release);
        let mut queued = 0;
        let mut setup_errno = 0;
        for (idx, w) in words.iter().enumerate() {
            // A requeue during an earlier pass may have moved this entry.
            *q.location(idx).lock() = FutexLocation {
                key: w.key,
                handle: None,
            };
            q.entry(idx).woken.store(false, Ordering::Relaxed);
            let Some((gen, current)) =
                futex_wait_seqlock_read_key(w.key, || futex_read_user_word(w.uaddr))
            else {
                setup_errno = EFAULT;
                break;
            };
            if current != w.val {
                setup_errno = EAGAIN;
                break;
            }
            futex_queue(w.key, tid, idx, waker.clone(), w.bitset, &q);
            queued = idx + 1;
            if futex_gen_key(w.key) != gen {
                match futex_read_user_word(w.uaddr) {
                    None => {
                        setup_errno = EFAULT;
                        break;
                    }
                    Some(v) if v != w.val => {
                        setup_errno = EAGAIN;
                        break;
                    }
                    Some(_) => {}
                }
            }
        }
        if setup_errno != 0 {
            let woken = futex_unqueue_multiple(&q, queued, tid);
            finish(uc);
            return woken.map_or(FutexBlock::Errno(setup_errno), FutexBlock::Woken);
        }
        if !deadline.is_some_and(SleepTarget::passed) {
            // SAFETY: uctx is live for the trap round-trip; the own-stack
            // park returns here when the wait ends.
            unsafe {
                ctx.save_user_state(uc.state.get() as *mut u8);
                *uc.exit_reason.get() = crate::user_task::EXIT_REASON_YIELDED;
            }
            own_stack_block_futex(ctx, &q);
        }
        let woken = futex_unqueue_multiple(&q, words.len(), tid);
        finish(uc);
        if let Some(idx) = woken {
            return FutexBlock::Woken(idx);
        }
        if deadline.is_some_and(SleepTarget::passed) {
            return FutexBlock::Errno(ETIMEDOUT);
        }
        // `signal_pending(current)`. The raw pending set, not just the
        // signals that need a handler or a default action: the park loop
        // ends on any of them, and only the return to user consumes an
        // ignored one, so re-parking would spin. Its restart is invisible.
        if is_signal_pending(tid) {
            return FutexBlock::Interrupted;
        }
        // Spurious wakeup: `goto retry`.
    }
}

/// End a blocking wait a signal interrupted — a [`futex_block`] that
/// reported [`FutexBlock::Interrupted`], an interrupted nanosleep: rewind
/// the syscall so signal delivery sees a restart-pending frame, and record
/// which Linux restart errno the wait stands for (`kind`, one of the
/// `SYSCALL_RESTART_*` constants). With a handler, delivery then completes
/// the syscall as -EINTR or keeps the rewind; with none, it re-executes.
pub(crate) fn restart_interrupted_syscall(ctx: &mut dyn TrapContext, kind: u32) {
    #[cfg(target_arch = "x86_64")]
    const SYSCALL_INSN_LEN: u64 = 2;
    #[cfg(target_arch = "aarch64")]
    const SYSCALL_INSN_LEN: u64 = 4;
    ctx.set_rip(ctx.rip().wrapping_sub(SYSCALL_INSN_LEN));
    if let Some(uctx) = crate::user_task::current_user_task() {
        // SAFETY: the in-flight task's poller-pinned ctx; atomic stores.
        unsafe {
            (*uctx)
                .syscall_parked_restarting
                .store(true, Ordering::Release);
            (*uctx).syscall_restart_kind.store(kind, Ordering::Release);
            // Another call blocks now, so no signal is kept for the last
            // `rt_sigtimedwait` any more. Kept, it would end this wait and
            // not be delivered, and the call would run again for ever.
            (*uctx).sigwait_reserve.store(0, Ordering::Release);
        }
    }
}

/// The re-check park the futex waits fall back to when [`futex_block`] has
/// no own-stack executor ([`FutexBlock::NoExecutor`]): the legacy longjmp
/// model, whose resumed task cannot return into this handler. It publishes
/// the word to the park loop (which re-registers it on every poll and
/// re-validates the word) and resumes userspace with 0 when the park ends —
/// a spurious wake the caller's futex loop re-checks. Without a yield hook
/// (the in-kernel test harness) it is a synchronous 0.
pub(crate) fn futex_wait_legacy(
    ctx: &mut dyn TrapContext,
    uaddr: u64,
    key: FutexKey,
    val: u32,
    deadline: Option<SleepTarget>,
    bitset: u32,
) {
    // Seqlock read: sample the wake generation BEFORE reading `*uaddr` (see
    // `futex_wait_seqlock_read` — sampling after the read loses a racing
    // FUTEX_WAKE and deadlocks a contended mutex/condvar under SMP).
    let Some((gen, current)) = futex_wait_seqlock_read_key(key, || futex_read_user_word(uaddr))
    else {
        ctx.set_return(SyscallReturn::ok((-EFAULT) as u64));
        return;
    };
    if current != val {
        ctx.set_return(SyscallReturn::ok((-EAGAIN) as u64));
        return;
    }
    if deadline.is_some_and(SleepTarget::passed) {
        ctx.set_return(SyscallReturn::ok((-ETIMEDOUT) as u64));
        return;
    }
    if let (Some(uctx), Some(hook)) = (
        crate::user_task::current_user_task(),
        crate::user_task::yield_hook(),
    ) {
        ctx.set_return(SyscallReturn::ok(0));
        // SAFETY: uctx is live for the trap round-trip.
        unsafe {
            let uc = &*uctx;
            uc.futex_park_gen.store(gen, Ordering::Release);
            // Expected word value — the park loop re-validates the word
            // against this on every re-check.
            uc.futex_val.store(val, Ordering::Release);
            // A plain wait parks as a plain waiter: never a PI handoff
            // candidate, even on a PI word (Refs #2574).
            futex_park_publish(uc, uaddr, key, bitset);
            park_until(uc, deadline);
            ctx.save_user_state(uc.state.get() as *mut u8);
            *uc.exit_reason.get() = crate::user_task::EXIT_REASON_YIELDED;
            if narf_scheduler::stackful::user_own_stack_enabled() {
                own_stack_block(ctx);
                return;
            }
            hook(uctx);
        }
        // unreachable
    }
    // Test/no-future fallback: synchronous success.
    ctx.set_return(SyscallReturn::ok(0));
}

/// Single-word wait of FUTEX_WAIT / FUTEX_WAIT_BITSET / futex2 `futex_wait`:
/// [`futex_block`] with the result written back. `Interrupted` is returned
/// to the caller, which owns the restart decision; every other outcome is
/// final and already set.
pub(crate) fn futex_wait_one(
    ctx: &mut dyn TrapContext,
    uaddr: u64,
    key: FutexKey,
    val: u32,
    deadline: Option<SleepTarget>,
    bitset: u32,
) -> bool {
    let word = FutexWaitWord {
        key,
        uaddr,
        val,
        bitset,
    };
    match futex_block(ctx, core::slice::from_ref(&word), deadline) {
        // "If we were woken (and unqueued), we succeeded, whatever."
        FutexBlock::Woken(_) => ctx.set_return(SyscallReturn::ok(0)),
        FutexBlock::Errno(errno) => ctx.set_return(SyscallReturn::ok((-errno) as u64)),
        FutexBlock::Interrupted => return true,
        FutexBlock::NoExecutor => futex_wait_legacy(ctx, uaddr, key, val, deadline, bitset),
    }
    false
}

const SIG_BLOCK: u32 = 0;
const SIG_UNBLOCK: u32 = 1;
const SIG_SETMASK: u32 = 2;

// ── Phase-2 signal gap-fills ────────────────────────────────────────
//
// Six more Linux signal-surface syscalls needed for relibc to bind
// directly: sigaltstack, rt_sigtimedwait, tkill, rt_sigsuspend,
// rt_sigpending. Each follows the same per-task BTreeMap storage
// shape as SIGNAL_PENDING / SIGNAL_MASK so the test reset hook
// drops all of it on `__test_signal_reset`.

/// Per-task alternate signal stack registration (Linux `stack_t`
/// shape: sp + flags + size). A signal whose handler has
/// `SA_ONSTACK` builds its sigframe on the alt stack instead of
/// the regular user RSP. `flags = SS_DISABLE (2)` means "no alt
/// stack active"; the entry stays in the table for round-trip
/// query semantics but no rewrite happens.
#[derive(Copy, Clone, Debug, Default)]
pub struct SigAltStack {
    pub sp: u64,
    pub flags: u32,
    pub size: u64,
}

/// `stack_t` flag bits Linux honours.
const SS_DISABLE: u32 = 2;
const SS_ONSTACK: u32 = 1;
/// Minimum altstack size — Linux MINSIGSTKSZ on x86_64 is 2048;
/// we honour the same lower bound.
pub(crate) const MIN_SIGSTKSZ: u64 = 2048;

static SIG_ALTSTACK: narf_lib::sync::IrqSafeSpinLock<Option<BTreeMap<u64, SigAltStack>>> =
    narf_lib::sync::IrqSafeSpinLock::new(None);

fn sigaltstack_table_init() {
    let mut g = SIG_ALTSTACK.lock();
    if g.is_none() {
        *g = Some(BTreeMap::new());
    }
}

/// Read the alternate signal stack for `task`. Returns the
/// registered slot or a zero-initialised `SigAltStack` with
/// `flags = SS_DISABLE` if the task never installed one.
pub fn sigaltstack_of(task: u64) -> SigAltStack {
    let g = SIG_ALTSTACK.lock();
    g.as_ref()
        .and_then(|m| m.get(&task).copied())
        .unwrap_or(SigAltStack {
            sp: 0,
            flags: SS_DISABLE,
            size: 0,
        })
}

/// Atomically consume the LOWEST pending signal in `set` for `task`:
/// clear its bit under the `SIGNAL_PENDING` lock and return the signum,
/// or `None` when nothing in `set` is pending. The single-lock
/// check-and-clear is what makes two racing consumers (e.g. the
/// return-to-user delivery hook vs a re-executed `rt_sigtimedwait`)
/// unable to both take the same instance.
// Function-pointer hook: arch trap dispatcher invokes this on
// every int-0x80 / syscall trap-return that's heading back to
// user mode, just before the asm tail iretq's. The arch passes
// the raw syscall number the user trapped on so SA_RESTART can
// consult the restartable-syscall table; a non-syscall caller
// (e.g. a future trap-after-IRQ delivery point) would pass
// `SYSCALL_NUM_NONE` and the restart path would short-circuit.
//
// Same shape as `install_address_space_lookup` so the trap path
// doesn't need a direct dep on this crate's signal internals.
pub type SignalDeliveryHook = fn(&mut dyn TrapContext, u32) -> bool;

// Installed once during boot and immutable afterward. Trap return consults
// this slot for every userspace-bound syscall, so a global IRQ-disabling lock
// here serialized otherwise unrelated CPUs and added interrupt masking to the
// common no-signal path.
static SIGNAL_DELIVERY_HOOK: AtomicUsize = AtomicUsize::new(0);

/// Install the function the arch trap path calls on every
/// user-bound int-0x80 trap-return. `install_core_syscalls`
/// auto-installs `default_signal_delivery`.
pub fn install_signal_delivery_hook(hook: SignalDeliveryHook) {
    SIGNAL_DELIVERY_HOOK.store(hook as usize, Ordering::Release);
}

/// Look up the currently-installed delivery hook, if any. The
/// arch trap dispatcher calls this on its way back to user.
pub fn signal_delivery_hook() -> Option<SignalDeliveryHook> {
    let raw = SIGNAL_DELIVERY_HOOK.load(Ordering::Acquire);
    if raw == 0 {
        None
    } else {
        // SAFETY: every non-zero value stored in SIGNAL_DELIVERY_HOOK is a
        // complete SignalDeliveryHook pointer. Acquire pairs with install.
        Some(unsafe { core::mem::transmute::<usize, SignalDeliveryHook>(raw) })
    }
}

/// Sentinel passed by callers that aren't on a syscall trap path.
/// Today only int 0x80 invokes the hook, but the constant exists
/// so future call sites (e.g. on-IRQ delivery) can reach the hook
/// without faking a syscall number — `is_restartable_syscall`
/// short-circuits to `false` on this value.
pub const SYSCALL_NUM_NONE: u32 = u32::MAX;

/// Subset of syscalls that observe Linux's "automatic restart on
/// SA_RESTART" semantics. POSIX-2017 §2.4 lists the not-restartable
/// set (the timeout/sleep/wait family); everything outside that set
/// is restartable when SA_RESTART is set.
///
/// NARF round 1: most syscalls are non-blocking today, so the
/// "interrupted by signal" return only fires from the explicitly
/// blocking ones. Of those, the timeout family is NOT restarted;
/// the rest ARE.
///
/// Returns `true` if the named syscall is in the "auto-restart on
/// SA_RESTART" set. The check is keyed on `Syscall::from_raw` so a
/// versioned wire number (top byte = version) still resolves to the
/// canonical syscall.
pub(crate) fn is_restartable_syscall(raw: u32) -> bool {
    if raw == SYSCALL_NUM_NONE {
        return false;
    }
    // Strip the version byte (top 8 bits) — restartability is a
    // property of the canonical syscall, not its versioned variant.
    let canonical = crate::syscall::syscall_number(raw);
    let n = match crate::syscall::Syscall::from_raw(canonical) {
        Some(s) => s,
        None => return false,
    };
    // Linux: signal-targeted timeout variants (nanosleep,
    // clock_nanosleep, rt_sigtimedwait, rt_sigsuspend, poll/
    // epoll_wait with a timeout, ...) are NEVER auto-restarted
    // regardless of SA_RESTART. The kernel returns
    // ERESTART_RESTARTBLOCK / EINTR and the user sees the
    // abbreviated sleep. See arch/x86/kernel/signal.c
    // §handle_signal.
    !matches!(
        n,
        crate::syscall::Syscall::Sleep
            | crate::syscall::Syscall::Nanosleep
            | crate::syscall::Syscall::ClockNanosleep
            | crate::syscall::Syscall::RtSigtimedwait
            | crate::syscall::Syscall::RtSigsuspend
            | crate::syscall::Syscall::Poll
            | crate::syscall::Syscall::Ppoll
            | crate::syscall::Syscall::Select
            | crate::syscall::Syscall::Pselect6
            | crate::syscall::Syscall::EpollWait
            | crate::syscall::Syscall::EpollPwait
            | crate::syscall::Syscall::EpollPwait2
            | crate::syscall::Syscall::Semop
            | crate::syscall::Syscall::Semtimedop
            | crate::syscall::Syscall::Msgsnd
            | crate::syscall::Syscall::Msgrcv
    )
}

#[doc(hidden)]
pub(crate) fn __test_is_restartable_syscall(raw: u32) -> bool {
    is_restartable_syscall(raw)
}

/// Build the `SigDeliveryParams` for `(task, action, signum,
/// syscall_no)`. Consults the per-task altstack registry + the
/// restartable-syscall table so the arch `deliver_signal` impl
/// has every signal-delivery decision pre-computed.
// A siginfo carries several independent scalars (code/addr/value/pid) plus the
// delivery context; bundling them would just move the same fields behind a
// struct the two call sites fill inline.
#[allow(clippy::too_many_arguments)]
fn build_delivery_params(
    task: u64,
    action: SigAction,
    signum: u32,
    syscall_no: u32,
    si_code: i32,
    si_addr: u64,
    si_value: u64,
    si_pid: u32,
) -> SigDeliveryParams {
    // Altstack: only honour if SA_ONSTACK is set AND the slot is
    // installed AND it's not SS_DISABLE. A misconfigured altstack
    // (size below MIN_SIGSTKSZ) was already rejected at install
    // time by `sys_sigaltstack`.
    let (altstack_sp, altstack_size) = if (action.flags & SA_ONSTACK) != 0 {
        let altstack = sigaltstack_of(task);
        if (altstack.flags & SS_DISABLE) == 0 && altstack.sp != 0 && altstack.size != 0 {
            (altstack.sp, altstack.size)
        } else {
            (0, 0)
        }
    } else {
        (0, 0)
    };
    SigDeliveryParams {
        handler: action.handler,
        restorer: action.restorer,
        signum,
        flags: action.flags,
        altstack_sp,
        altstack_size,
        restartable_syscall: is_restartable_syscall(syscall_no),
        si_code,
        si_addr,
        si_value,
        si_pid,
        // The caller stamps these after building: only an asynchronous signal
        // has a sender, and only the syscall-exit delivery path can know the
        // frame is a restart-pending park.
        si_uid: 0,
        prerewound_syscall: false,
        si_raw: None,
    }
}

/// Default delivery hook: pick SIGKILL, or else the lowest pending unmasked
/// signal, look up its handler, ask the trap context to rewrite
/// itself to deliver. Fast path — when nothing's pending it
/// takes a single lock + a single bitmap read and returns.
///
/// `syscall_no` is the raw wire number of the syscall the trap
/// is returning from (or `SYSCALL_NUM_NONE` if the hook is being
/// driven from a non-syscall path). Consulted only for the
/// `SA_RESTART` decision.
///
/// SA flag handling:
/// - SA_NODEFER (0x4000_0000): if set, don't auto-block the
///   delivered signal during handler execution. Default Linux
///   behaviour adds the delivered signal to the mask for the
///   duration of the handler; SA_NODEFER opts out so the handler
///   can recursively re-enter on the same signal (used by stack
///   traces, dump-and-die handlers).
/// - SA_RESETHAND (0x8000_0000): clear the handler after delivery
///   so the next occurrence falls through to the default action.
/// - SA_ONSTACK / SA_SIGINFO / SA_RESTART: passed through to the
///   arch `deliver_signal` via the `SigDeliveryParams` so the
///   arch can lay out the frame on the altstack (SA_ONSTACK),
///   push the 3-arg siginfo_t+ucontext frame (SA_SIGINFO), and
///   rewind RIP for re-execution (SA_RESTART).
#[inline]
pub fn default_signal_delivery(ctx: &mut dyn TrapContext, syscall_no: u32) -> bool {
    // u64::MAX = no restriction: consider every deliverable signal. The
    // timer-IRQ preemptive path calls the restricted form with a narrower
    // mask (eager / fatal-unhandled only).
    default_signal_delivery_restricted(ctx, syscall_no, u64::MAX, false)
}

/// Delivery over a RESTART-PENDING syscall frame: the in-flight syscall
/// parked and rewound RIP for re-execution (`syscall_parked_restarting` +
/// exit-RIP still at the syscall instruction). `syscall_no` is the real
/// wire number so the SA_RESTART restartability decision applies; a caught
/// signal without SA_RESTART (or on a never-restartable syscall) completes
/// the syscall as -EINTR instead of letting the rewound RIP restart it
/// (Linux `handle_signal` semantics).
#[inline]
pub fn default_signal_delivery_restart_pending(ctx: &mut dyn TrapContext, syscall_no: u32) -> bool {
    default_signal_delivery_restricted(ctx, syscall_no, u64::MAX, true)
}

/// Body of `default_signal_delivery`, but only signals whose bit is set in
/// `restrict` are eligible. Picks SIGKILL, or else the lowest eligible signal
/// (`pending & !mask & restrict`) and delivers it through the same handler
/// / default-action path.
#[inline]
pub(crate) fn default_signal_delivery_restricted(
    ctx: &mut dyn TrapContext,
    syscall_no: u32,
    restrict: u64,
    prerewound: bool,
) -> bool {
    let at = signal_delivery_at(syscall_no, prerewound);
    signal_delivery_with(ctx, syscall_no, restrict, prerewound, at)
}

/// Delivery on the return from system call `nr`, which has completed: a
/// handler does not restart it, and a tracer that stops the thread here sees
/// what it returned.
#[inline]
pub(crate) fn default_signal_delivery_after_syscall(ctx: &mut dyn TrapContext, nr: u32) -> bool {
    let at = crate::ptrace::At::Returned(u64::from(nr));
    signal_delivery_with(ctx, SYSCALL_NUM_NONE, u64::MAX, false, at)
}

/// Where the registers of a thread that stops on this return are: the
/// register view its tracer gets.
fn signal_delivery_at(syscall_no: u32, prerewound: bool) -> crate::ptrace::At {
    if syscall_no == SYSCALL_NUM_NONE {
        return crate::ptrace::At::User;
    }
    let nr = u64::from(syscall_no);
    if !prerewound {
        return crate::ptrace::At::Returned(nr);
    }
    let kind = crate::user_task::current_user_task().map_or(
        crate::user_task::SYSCALL_RESTART_SYS,
        // SAFETY: the in-flight task's poller-pinned ctx; atomic load.
        |u| unsafe { (*u).syscall_restart_kind.load(Ordering::Acquire) },
    );
    crate::ptrace::At::Restart(nr, kind)
}

fn signal_delivery_with(
    ctx: &mut dyn TrapContext,
    syscall_no: u32,
    restrict: u64,
    prerewound: bool,
    at: crate::ptrace::At,
) -> bool {
    if !ctx.returning_to_user() {
        return false;
    }
    // get_signal runs the task work before it looks for a signal, whose frame
    // is not part of what a deferred call chain has to tell.
    crate::perf_event::deferred::tell_frames();
    // Take the notification BEFORE testing the global empty fast path. A
    // later raise sets it again and survives this return; clearing it after
    // the empty check could erase that raise. Clear stale notifications even
    // when sigwait/signalfd on another thread consumed the final shared bit.
    let user = crate::user_task::current_user_task();
    if let Some(ptr) = user {
        // SAFETY: the in-flight task owns this poller-pinned context.
        let uctx = unsafe { &*ptr };
        // `exit_to_user_mode_loop`'s single `TIF_SIGPENDING` test.
        if !signal_return_needs_work(uctx) {
            return false;
        }
        // Consume the hint BEFORE reading the state it summarises. A raise
        // that lands after this swap re-sets it and is seen next return; the
        // tail below re-sets it if deliverable work is left behind.
        uctx.sigpending.swap(false, Ordering::AcqRel);
    }
    let notified = user
        .map(|ptr| {
            // SAFETY: the in-flight task owns this poller-pinned context.
            let task = unsafe { &*ptr };
            task.signal_delivery_notified.load(Ordering::Acquire)
                && task.signal_delivery_notified.swap(false, Ordering::AcqRel)
        })
        .unwrap_or(true);
    let task = current_task_id();
    // The common syscall-return case has no pending signals anywhere and no
    // stop to take part in. Avoid locking the task's sharded B-tree until a
    // writer has published a non-empty pending bitmap.
    if SIGNAL_PENDING_TASKS.load(Ordering::Acquire) == 0
        && crate::jobctl::flags(task) & (crate::jobctl::PENDING_MASK | crate::jobctl::TRAP_FREEZE)
            == 0
        && !crate::jobctl::notify_pending(task)
    {
        return false;
    }
    let selected = notified || signal_pending_private(task) & !signal_mask_of(task) != 0;
    let allowed = if selected {
        restrict
    } else {
        restrict & UNBLOCKABLE_MASK
    };
    let delivered = signal_delivery_loop(ctx, syscall_no, allowed, prerewound, at);
    if let Some(ptr) = user {
        // SAFETY: as above; only atomic notification state is touched.
        let uctx = unsafe { &*ptr };
        let mask = signal_mask_of(task);
        if selected && signal_pending_of(task) & !mask != 0 {
            uctx.signal_delivery_notified.store(true, Ordering::Release);
        }
        // `recalc_sigpending`: work this return did not finish — a second
        // pending signal, one held back by a sigwait reservation or by
        // `restrict`, a stop or trap still to take — keeps the hint set.
        if signal_pending_private(task) & !mask != 0 || crate::jobctl::pending(task) {
            uctx.sigpending.store(true, Ordering::Release);
        }
    }
    delivered
}

/// How [`dispatch_signal`] went.
enum Dispatched {
    /// The thread runs a handler or is gone: the return goes ahead.
    Done,
    /// The signal was dropped, or the thread stopped and went on: look for
    /// more.
    Again,
    /// The handler's frame could not be written, and the signal is gone: the
    /// thread is to take a SIGSEGV ([`force_signal_frame_fault`]).
    NoFrame,
}

/// `get_signal`, the loop: the stops and traps the running thread has to take,
/// then the signals it has to take, one after another, until one is for a
/// handler or ends it. True if it did anything.
#[inline(never)]
fn signal_delivery_loop(
    ctx: &mut dyn TrapContext,
    syscall_no: u32,
    restrict: u64,
    prerewound: bool,
    at: crate::ptrace::At,
) -> bool {
    let task = current_task_id();
    let mut acted = false;
    loop {
        // `get_signal`: "Has this task already been marked for death?" — before
        // anything is dequeued, so that no signal meant for the process is lost
        // with a thread that an exec ends.
        if crate::group_exec::condemned(task) {
            crate::task_events::signal_delivered(9, || [0; 128], || None);
            exit_condemned_thread(ctx);
            return true;
        }
        // `SIGNAL_CLD_MASK`: SIGCONT ended a stop of the process, and this
        // thread tells the parent.
        notify_continued(task);
        // A fatal signal ends a stop and is taken before one (`get_signal`
        // tests `fatal_signal_pending` first). Stopping first made a SIGSTOPped
        // task that was blocked in a syscall immortal.
        if !task_fatal_signal_pending(task) {
            let state = crate::jobctl::flags(task);
            if state & crate::jobctl::STOP_PENDING != 0 {
                // `do_signal_stop(0)`: a stop of the process that another
                // thread started.
                match stop_current(ctx, task, 0) {
                    StopTaken::Stopped => {
                        acted = true;
                        continue;
                    }
                    StopTaken::Stays => return true,
                    StopTaken::Not => {}
                }
            }
            if crate::jobctl::flags(task) & crate::jobctl::TRAP_MASK != 0 {
                // `do_jobctl_trap`.
                match crate::ptrace::jobctl_trap(ctx, at) {
                    crate::ptrace::TrapEnd::NotTrapped => {}
                    crate::ptrace::TrapEnd::Resumed => {
                        acted = true;
                        continue;
                    }
                    crate::ptrace::TrapEnd::Stays => return true,
                }
            }
            if crate::jobctl::freezer_trap(crate::jobctl::flags(task)) {
                // `do_freezer_trap`: the thread's cgroup is frozen. It sleeps
                // with its signals pending until a thaw, SIGKILL, or a stop
                // or trap to take first, then looks again.
                match freeze_current(ctx, task) {
                    StopTaken::Stopped => {
                        acted = true;
                        continue;
                    }
                    StopTaken::Stays => return true,
                    StopTaken::Not => {}
                }
            }
        }
        // Private and group-shared pending together (`dequeue_signal` reads
        // `tsk->pending`, then `signal->shared_pending`).
        let Some((signum, src)) = pick_deliverable(task, restrict) else {
            return acted;
        };
        // Own this exact instance before looking up its action or writing user
        // memory. Selection above is only a hint: a sibling sigwait/signalfd may
        // have consumed it in the meantime. The outer None means the hint went
        // stale; an inner None is a real pending signal without queued siginfo.
        // No queue or pending-set lock remains held across frame construction.
        let Some((_, queued)) = sigwait_take_locked(src, sig_bit(signum)) else {
            return acted;
        };
        acted = true;
        if crate::jobctl::is_stop_signal(signum) {
            // `JOBCTL_STOP_DEQUEUED`: a SIGCONT from here on takes it back.
            crate::jobctl::dequeue_stop(task);
        }
        let mut signum = signum;
        let mut traced_info = None;
        if signum != 9 && crate::ptrace::is_traced(task) {
            // `ptrace_signal`: the tracer sees it first, and may cancel it,
            // change it or change its siginfo.
            let info = ptrace_signal_siginfo(signum, queued);
            match crate::ptrace::ptrace_signal(ctx, signum, info, src, at) {
                crate::ptrace::Delivery::Cancelled => continue,
                crate::ptrace::Delivery::Stays => return true,
                crate::ptrace::Delivery::Deliver(signr, info) => {
                    signum = signr;
                    traced_info = Some(info);
                }
            }
        }
        let info = match traced_info {
            Some(bytes) => {
                let mut params = SigDeliveryParams {
                    signum,
                    ..SigDeliveryParams::default()
                };
                params.set_siginfo_bytes(&bytes);
                params
            }
            None => QueuedSiginfo::delivery(signum, queued),
        };
        match dispatch_signal(ctx, task, signum, src, info, syscall_no, prerewound) {
            Dispatched::Done => return true,
            Dispatched::Again => continue,
            Dispatched::NoFrame => {
                force_signal_frame_fault(ctx, signum);
                return true;
            }
        }
    }
}

/// `next_signal` for the running thread over what it may take now: not what it
/// blocks, not what a sigwait of its waits for, but SIGKILL and SIGSTOP always,
/// and SIGKILL before all others.
pub(crate) fn pick_deliverable(task: u64, restrict: u64) -> Option<(u32, u64)> {
    let pending = signal_pending_of(task);
    if pending == 0 {
        return None;
    }
    let mask = signal_bits_get(&SIGNAL_MASK, task);
    // Linux `do_sigtimedwait` `real_blocked` semantics: while this task is
    // parked in / re-executing `rt_sigtimedwait` (`sigwait_set` armed), signals
    // in the waited set belong to the WAITER — `sigwait_take_locked`
    // dequeues them on the re-execution — and must NOT be delivered to a handler here even
    // when they are unblocked. stress-ng --sigrt waits on RT signals it leaves
    // UNBLOCKED with nop handlers installed; without this reservation the nop
    // handler steals the graceful-shutdown `sigqueue(sival=0)` and the child
    // parks in `sigwaitinfo` forever (the --sigrt hang).
    // Both the live park routing (`sigwait_set`) AND the sticky reservation
    // (`sigwait_reserve`, armed by every rt_sigtimedwait and released at the
    // task's next non-sigwait park) — the latter covers the processing gap
    // BETWEEN consecutive sigtimedwaits, where the nop-handler sigreturn
    // chain would otherwise drain the waiter's queue (and eat stress-ng
    // --sigrt's shutdown marker).
    let sigwait_reserved = sigwait_reserved();
    // SIGKILL(9)/SIGSTOP(19) are unblockable AND unwaitable: Linux never lets a
    // signal mask OR a sigtimedwait set/reservation swallow them. The mask
    // already strips them at sigprocmask time, but `sigwait_reserved` does not —
    // so a CPU-bound task holding a STICKY `sigwait_reserve` from an earlier
    // rt_sigtimedwait (released only at its next non-sigwait park, which a
    // busy-looping stress-ng worker never reaches) would otherwise blackhole
    // even SIGKILL and run forever. That is the stress-ng `--sequential` SMP
    // stall: a wedged worker group `timeout(1)` itself could not SIGKILL-reap.
    // Force SIGKILL/SIGSTOP past the reservation.
    let kill_stop = sig_bit(9) | sig_bit(19);
    let allowed = (!mask & restrict & !sigwait_reserved) | (restrict & kill_stop);
    if pending & allowed == 0 {
        return None;
    }
    // `get_signal` finds the thread marked for death before it dequeues
    // anything. A signal with a lower number must not come first: with a
    // SIGKILL pending a traced thread does not trap for it but puts it back
    // (`ptrace_signal`), and would find it again each time.
    let allowed = if pending & allowed & sig_bit(9) != 0 {
        sig_bit(9)
    } else {
        allowed
    };
    // `src` is the set the signal is dequeued from: every consume below
    // (pending bit, queued payload) operates on that set, not blindly on the
    // thread's private one.
    next_deliverable(task, allowed)
}

/// How [`stop_current`] went.
enum StopTaken {
    /// The thread stopped and has been continued.
    Stopped,
    /// It stays stopped: there is no stack to sleep on, as in the test harness.
    Stays,
    /// It did not stop: there was nothing to stop for any more, or it is traced
    /// and has a trap pending instead, which the caller takes next.
    Not,
}

/// `do_signal_stop(signum)` for the running thread, and with 0 for a stop of
/// its process that it has pending: it stops, and tells the parent if it was
/// the last thread to. A traced thread does not stop here: it has the trap of
/// the stop pending, and returns to take it (`do_signal_stop` returns false,
/// and `get_signal` goes on to `do_jobctl_trap`). Its STOP_PENDING stays until
/// that trap, so treating the trap as a stop would only come back here.
fn stop_current(ctx: &mut dyn TrapContext, task: u64, signum: u32) -> StopTaken {
    match crate::jobctl::stop(task, signum) {
        crate::jobctl::Turn::Nothing | crate::jobctl::Turn::Trap => StopTaken::Not,
        crate::jobctl::Turn::Sleep { last } => {
            if last {
                notify_cldstop(task, None, CLD_STOPPED);
            }
            if crate::user_task::stop_sleep(ctx, crate::jobctl::STOPPED) {
                StopTaken::Stopped
            } else {
                StopTaken::Stays
            }
        }
    }
}

/// `do_freezer_trap` for the running thread: it sleeps in the cgroup freezer
/// until [`crate::jobctl::CGROUP_FROZEN`] is cleared. Unlike a stop, nobody is
/// told: the parent gets no SIGCHLD, and SIGCONT does not end it.
fn freeze_current(ctx: &mut dyn TrapContext, task: u64) -> StopTaken {
    if !crate::jobctl::enter_freezer(task) {
        return StopTaken::Not;
    }
    if crate::user_task::stop_sleep(ctx, crate::jobctl::CGROUP_FROZEN) {
        crate::jobctl::leave_freezer(task);
        StopTaken::Stopped
    } else {
        StopTaken::Stays
    }
}

/// The action for `signum`, which the running thread `task` took from pending
/// set `src` with `info`: a handler's frame, nothing, or the default action.
fn dispatch_signal(
    ctx: &mut dyn TrapContext,
    task: u64,
    signum: u32,
    src: u64,
    info: SigDeliveryParams,
    syscall_no: u32,
    prerewound: bool,
) -> Dispatched {
    crate::task_events::signal_delivered(
        signum,
        || info.siginfo_bytes(),
        || sigaction_lookup_full(task, signum as usize),
    );
    let action = match sigaction_lookup_full(task, signum as usize) {
        Some(a) if a.handler != 0 => a,
        _ if default_action_is_not_for(task, signum) => {
            // It was blocked when it was sent, or a tracer let it through.
            purge_sigqueue(src, signum);
            return Dispatched::Again;
        }
        _ => {
            // No user handler installed → POSIX default action.
            // The instance was already dequeued with its payload above.
            match default_signal_action(signum) {
                DefaultAction::Ignore | DefaultAction::Continue => {
                    // Silently consumed. Discard any queued RT payloads too —
                    // each queued ignored instance is "delivered" by being
                    // dropped (signal(7)). SIGCONT did its work when it was
                    // sent (`prepare_signal`).
                    purge_sigqueue(src, signum);
                    return Dispatched::Again;
                }
                DefaultAction::Terminate => {
                    terminate_current_task(ctx, task, signum, false);
                    // unreachable when a UserTaskFuture is in flight.
                    return Dispatched::Done;
                }
                DefaultAction::CoreDump => {
                    terminate_current_task(ctx, task, signum, true);
                    // unreachable when a UserTaskFuture is in flight.
                    return Dispatched::Done;
                }
                DefaultAction::Stop => {
                    // A stop from the terminal does not stop a process group
                    // that nobody outside could continue. Checked before the
                    // stop, as anything may have changed since the signal was
                    // sent.
                    if signum != 19 && is_current_pgrp_orphaned() {
                        return Dispatched::Again;
                    }
                    return match stop_current(ctx, task, signum) {
                        StopTaken::Stays => Dispatched::Done,
                        StopTaken::Stopped | StopTaken::Not => Dispatched::Again,
                    };
                }
            }
        }
    };
    // SIG_IGN (handler == 1) is NOT a real handler: silently consume the
    // pending signal instead of building a frame and "delivering" it. The old
    // code passed handler==1 straight to deliver_signal, which set the user
    // RIP to 1 and returned there → an immediate user fault. SIG_DFL (0) never
    // reaches here (the arm above applies the default action); a SIG_IGN slot is
    // the only `handler <= 1` case.
    if action.handler <= 1 {
        // SIG_IGN consumes every queued RT instance with the bit.
        purge_sigqueue(src, signum);
        return Dispatched::Again;
    }
    if deliver_to_handler(ctx, task, signum, action, info, syscall_no, prerewound) {
        Dispatched::Done
    } else {
        Dispatched::NoFrame
    }
}

/// Whether system call `raw` waits in a System V semaphore or message queue.
fn parks_in_sysvipc(raw: u32) -> bool {
    matches!(
        crate::syscall::Syscall::from_raw(crate::syscall::syscall_number(raw)),
        Some(
            crate::syscall::Syscall::Semop
                | crate::syscall::Syscall::Semtimedop
                | crate::syscall::Syscall::Msgsnd
                | crate::syscall::Syscall::Msgrcv
        )
    )
}

/// `handle_signal`: build the frame of `action`'s handler for `signum` with
/// `info`. False if it could not be written.
fn deliver_to_handler(
    ctx: &mut dyn TrapContext,
    task: u64,
    signum: u32,
    action: SigAction,
    info: SigDeliveryParams,
    mut syscall_no: u32,
    mut prerewound: bool,
) -> bool {
    // An operation that ended before the signal got here is not interrupted:
    // its call returns, and the handler runs after it.
    if prerewound && parks_in_sysvipc(syscall_no) {
        if let Some(ret) = crate::sysvipc::settle_interrupted_wait(task) {
            #[cfg(not(target_arch = "aarch64"))]
            const SYSCALL_INSN_LEN: u64 = 2;
            #[cfg(target_arch = "aarch64")]
            const SYSCALL_INSN_LEN: u64 = 4;
            ctx.set_rip(ctx.rip().wrapping_add(SYSCALL_INSN_LEN));
            ctx.set_return(ret);
            abort_restart_pending_park_state(task);
            syscall_no = SYSCALL_NUM_NONE;
            prerewound = false;
        }
    }
    // The siginfo it was sent with, or the one its tracer gave it.
    let mut params = build_delivery_params(
        task,
        action,
        signum,
        syscall_no,
        info.si_code,
        info.si_addr,
        info.si_value,
        info.si_pid,
    );
    params.si_uid = info.si_uid;
    params.prerewound_syscall = prerewound;
    if prerewound {
        // The park's own restart errno refines the syscall-number table
        // (`handle_signal`): -ERESTARTNOINTR restarts whatever the handler's
        // SA_RESTART says, -ERESTART_RESTARTBLOCK never restarts across a
        // handler. The arch frame writers restart a prerewound frame iff
        // `SA_RESTART && restartable_syscall`, so express both that way.
        let kind = crate::user_task::current_user_task().map_or(
            crate::user_task::SYSCALL_RESTART_SYS,
            // SAFETY: the in-flight task's poller-pinned ctx; atomic load.
            |u| unsafe { (*u).syscall_restart_kind.load(Ordering::Acquire) },
        );
        match kind {
            crate::user_task::SYSCALL_RESTART_NOINTR => {
                params.flags |= SA_RESTART;
                params.restartable_syscall = true;
            }
            crate::user_task::SYSCALL_RESTART_RESTARTBLOCK => {
                params.restartable_syscall = false;
            }
            _ => {}
        }
    }
    let interrupted_rsp = ctx.user_rsp();
    if !ctx.deliver_signal(&params) {
        // Linux signal_setup_done -> force_sigsegv: this instance is already
        // consumed. Retrying a peeked payload is not safe against another
        // consumer, and an unwritable frame must not silently lose a signal.
        return false;
    }
    // The frame builder just converted a restart-pending syscall to a
    // completed -EINTR (prerewound + no SA_RESTART keep). The re-execution
    // that would have unwound the park's cross-execution state now never
    // happens — release it here (today: the FIFO open's pre-installed fd,
    // whose open count would otherwise register a phantom reader/writer
    // forever) and drop the restart marker.
    const SA_RESTART: u32 = 0x10_00_00_00;
    if params.prerewound_syscall
        && !((params.flags & SA_RESTART) != 0 && params.restartable_syscall)
    {
        abort_restart_pending_park_state(task);
    }
    // If this task is parked in rt_sigtimedwait, this handler-bound signal
    // (necessarily OUT of the sigwait set — in-set signals are blocked and
    // consumed by the rt_sigtimedwait peek/take path, never delivered here) is interrupting
    // the wait. Mark it so the re-executed rt_sigtimedwait returns -EINTR
    // even though this delivery is about to clear the pending bit before
    // the re-execution can observe it. Without this a SIGALRM (stress-ng
    // --sigrt's timeout) is delivered but the syscall re-parks forever.
    if let Some(u) = crate::user_task::current_user_task() {
        // SAFETY: the in-flight task's poller-pinned UserTaskCtx; atomics only.
        unsafe {
            let sw = (*u).sigwait_set.load(Ordering::Acquire);
            if sw != 0 && (sw & sig_bit(signum)) == 0 {
                (*u).sigwait_interrupted.store(true, Ordering::Release);
            }
        }
    }
    // Remember whether this frame is the restorer-based Linux
    // rt_sigframe so `sys_sigreturn` resolves it from RSP.
    // Record how sys_sigreturn must read this frame back — resolve-from-RSP and
    // the rt-vs-legacy layout — pushing a fresh stack record so a nested handler
    // can't clobber it. The layout must match deliver_signal's `want_siginfo ||
    // force_rt` (SA_SIGINFO=0x4, see syscall.rs). Never re-derive from user memory.
    push_sigreturn_record(
        task,
        params.restorer != 0,
        (params.flags & 0x4) != 0 || params.restorer != 0,
        interrupted_rsp,
        params.altstack_sp != 0,
    );
    finish_signal_delivery(task, signum, action);
    true
}

/// Common post-frame bookkeeping for queued signals, CPU faults and seccomp.
/// In particular rustc installs a returning SA_RESETHAND fault handler: leaving
/// it installed retries the same failing instruction and prints forever.
fn finish_signal_delivery(task: u64, signum: u32, action: SigAction) {
    // Save the pre-handler mask so `sys_sigreturn` restores it (POSIX),
    // undoing the auto-block below. Captured BEFORE the SA_NODEFER OR so the
    // restored value is the mask in effect when the handler was entered.
    // A pending `rt_sigsuspend` record takes precedence: the mask this
    // handler's sigreturn must restore is the PRE-SUSPEND mask, not the
    // temporary suspend mask the wait installed (Linux TIF_RESTORE_SIGMASK).
    {
        let cur = take_suspend_saved_mask(task).unwrap_or_else(|| signal_mask_of(task));
        set_sigreturn_saved_mask(task, cur);
    }
    // `signal_delivered`: the handler runs with `sa_mask` blocked as well, and
    // with the delivered signal, so that it is not re-entered, unless
    // SA_NODEFER says otherwise.
    let mut blocked = action.mask;
    if (action.flags & SA_NODEFER) == 0 {
        blocked |= sig_bit(signum);
    }
    let changed = signal_bits_update(&SIGNAL_MASK, task, |slot| {
        let old = *slot;
        *slot |= blocked;
        (old, *slot)
    });
    if let Some((old, new)) = changed {
        // Another pending shared instance of a signal that the handler now
        // blocks belongs to a sibling that does not (`signal_setup_done` ->
        // `set_current_blocked` -> `retarget_shared_pending`).
        note_mask_change(task, old, new);
    }
    // SA_RESETHAND: one-shot — the next occurrence falls through to the
    // default action. Only the handler is reset (`get_signal`), in the
    // (possibly shared) live sighand, per Linux thread-group semantics.
    if (action.flags & SA_RESETHAND) != 0 {
        if let Some(h) = task_map_get(&SIGACTION_TABLE, task) {
            h.lock()[signum as usize].handler = 0;
        }
    }
}

/// Linux force_sigsegv: a failed SIGSEGV frame is fatal; an ignored or
/// blocked SIGSEGV also becomes default/unblocked so bad stacks cannot evade
/// termination. A usable SIGSEGV handler may recover using its altstack.
fn force_signal_frame_fault(ctx: &mut dyn TrapContext, failed_signal: u32) {
    let task = current_task_id();
    reset_unusable_sigsegv(task, failed_signal);
    if !sync_signal_hook().is_some_and(|hook| hook(ctx, 13, SyncFaultInfo::default())) {
        terminate_current_task(ctx, task, SIGSEGV, true);
    }
}

/// The disposition half of [`force_signal_frame_fault`].
fn reset_unusable_sigsegv(task: u64, failed_signal: u32) {
    let mask = signal_mask_of(task);
    let blocked = mask & sig_bit(SIGSEGV) != 0;
    let ignored =
        sigaction_lookup_full(task, SIGSEGV as usize).is_some_and(|action| action.handler <= 1);
    if failed_signal == SIGSEGV || blocked || ignored {
        if let Some(actions) = task_map_get(&SIGACTION_TABLE, task) {
            actions.lock()[SIGSEGV as usize].handler = 0;
        }
    }
    if blocked {
        set_signal_mask_for_task(task, mask & !sig_bit(SIGSEGV));
    }
}

// ── Synchronous-signal delivery for CPU exceptions ────────────────
//
// Counterpart to the async hook above. The async path runs on
// every int-0x80 trap-return and consumes the per-task pending
// bitmap (the work `kill(2)` leaves behind). The synchronous path
// runs from `rust_trap_handler` for vectors 0..31 (CPU exceptions)
// when the trap came from user mode AND a sigaction handler is
// registered for the matching signal. It rewrites the trap frame
// to deliver the signal at user mode, mirroring the async hook's
// `deliver_signal` path so the frame layout the handler observes
// is identical.
//
// Strict gating on `frame.cs.RPL == 3` (caller's responsibility)
// keeps kernel-mode CPU exceptions on the existing probe-catch /
// panic path: probes are for kernel-issued recovery (test
// infrastructure), user-mode crashes are this new path. The two
// don't overlap.

/// POSIX signal numbers we map to. Stage-4 first cut: the
/// minimum set the synchronous-signal path can possibly raise.
/// The full table is `[1..=31]`, but only these can come from
/// CPU exceptions on x86_64 today.
const SIGILL: u32 = 4;
const SIGTRAP: u32 = 5;
const SIGBUS: u32 = 7;
const SIGFPE: u32 = 8;
const SIGSEGV: u32 = 11;

/// Map an x86_64 CPU-exception vector to the POSIX signal a
/// synchronous-delivery handler should observe. Returns `None`
/// for vectors that aren't user-recoverable through a signal
/// handler (the trap path falls back to its existing panic
/// surface for those).
///
/// References: AMD APM Vol 2 §8.2 (vector → exception map),
/// SUSv5 `<signal.h>` for the signal-number table.
pub fn vector_to_signum(vector: u64) -> Option<u32> {
    match vector {
        0 => Some(SIGFPE),   // #DE divide-by-zero / div overflow
        1 => Some(SIGTRAP),  // #DB debug / single step
        3 => Some(SIGTRAP),  // #BP breakpoint
        4 => Some(SIGFPE),   // #OF overflow
        5 => Some(SIGSEGV),  // #BR bounds
        6 => Some(SIGILL),   // #UD undefined opcode
        9 => Some(SIGFPE),   // coprocessor segment overrun
        10 => Some(SIGSEGV), // #TS invalid TSS
        11 => Some(SIGBUS),  // #NP segment not present
        12 => Some(SIGBUS),  // #SS stack segment
        13 => Some(SIGSEGV), // #GP general protection
        14 => Some(SIGSEGV), // #PF page fault
        16 => Some(SIGFPE),  // #MF x87 floating point
        17 => Some(SIGBUS),  // #AC alignment check
        19 => Some(SIGFPE),  // #XM SIMD floating point
        SYNC_HW_BREAKPOINT => Some(SIGTRAP),
        _ => None,
    }
}

/// The sync-fault vector of an arm64 hardware breakpoint or watchpoint
/// exception from EL0 (`ESR_ELx_EC_BREAKPT_LOW`, `ESR_ELx_EC_WATCHPT_LOW`):
/// SIGTRAP `TRAP_HWBKPT` at its trigger address, the PC or the watched
/// address. Not an x86 vector.
pub const SYNC_HW_BREAKPOINT: u64 = 0x100;

/// Per-fault payload the arch trap path hands to the sync-signal
/// hook. Wave-58: `addr` is the faulting address (CR2 on x86_64
/// #PF, FAR_EL1 on aarch64 sync EL0 aborts). 0 for vectors that
/// don't have one (#UD/#DE/#OF/#BP — the hook substitutes RIP).
#[derive(Copy, Clone, Debug, Default)]
pub struct SyncFaultInfo {
    /// Faulting address (CR2 / FAR_EL1). 0 when N/A.
    pub addr: u64,
    /// A page fault on a MAPPED file page the file refused
    /// (`VM_FAULT_SIGBUS`: past end-of-file, out of space, I/O error).
    /// Delivered as SIGBUS / `BUS_ADRERR` rather than SIGSEGV — Linux
    /// `do_sigbus` for a `VM_FAULT_SIGBUS` user fault.
    pub bus: bool,
    /// The protection key of the mapping, for a page fault that it caused:
    /// SIGSEGV / `SEGV_PKUERR` with this as `si_pkey`.
    pub pkey: Option<u8>,
}

/// Function-pointer hook the arch trap dispatcher calls for
/// every CPU exception (vectors 0..31) that originated in user
/// mode. Returns `true` if the trap frame was rewritten to
/// deliver a signal — the trap dispatcher should then return
/// directly so `iretq` lands at the rewritten user RIP.
/// Returns `false` if no handler was installed (or the vector
/// has no signal mapping); the caller falls through to the
/// existing panic / probe-catch path.
type SyncSignalHook = fn(&mut dyn TrapContext, u64, SyncFaultInfo) -> bool;

// CPU-exception delivery has the same install-once lifetime as the normal
// trap-return hook. Keep faults on a lock-free lookup path too.
static SYNC_SIGNAL_HOOK: AtomicUsize = AtomicUsize::new(0);

/// Install the function the arch trap path calls on user-mode
/// CPU exceptions. `install_core_syscalls` auto-installs
/// `default_sync_signal_delivery`.
pub fn install_sync_signal_hook(hook: SyncSignalHook) {
    SYNC_SIGNAL_HOOK.store(hook as usize, Ordering::Release);
}

/// Look up the currently-installed sync-signal hook, if any.
pub fn sync_signal_hook() -> Option<SyncSignalHook> {
    let raw = SYNC_SIGNAL_HOOK.load(Ordering::Acquire);
    if raw == 0 {
        None
    } else {
        // SAFETY: every non-zero value stored in SYNC_SIGNAL_HOOK is a
        // complete SyncSignalHook pointer. Acquire pairs with install.
        Some(unsafe { core::mem::transmute::<usize, SyncSignalHook>(raw) })
    }
}

/// Default sync-signal hook: map vector → signum, look up the
/// calling task's handler, rewrite the trap frame.
///
/// Returns `false` (no rewrite) when:
///   - the vector has no signal mapping (e.g. #NMI)
///
/// Returns `true` when:
///   - a sigaction handler was installed and the frame was rewritten
///     to deliver it, OR
///   - no handler was installed and the POSIX default action for the
///     signal was Terminate / CoreDump — in which case the task is
///     retired through the same exit hook `sys_exit_task` uses, with
///     wstatus pre-staged so wait4 sees `WIFSIGNALED + WTERMSIG`.
///     The trap dispatcher must NOT fall through to its panic path.
///
/// SA_RESTART is intentionally a no-op on this path: a CPU
/// exception is not a syscall trap (`restartable_syscall =
/// false`), so the arch never rewinds RIP. SA_ONSTACK and
/// SA_SIGINFO, SA_NODEFER and SA_RESETHAND are honoured as on the async path.
///
/// For SA_SIGINFO synchronous signals, the arch stamps an
/// architecture-specific `si_code` and the faulting address into
/// the user-visible `siginfo_t`. Mapping per
/// `arch/x86/include/uapi/asm/siginfo.h`:
///   #PF (vector 14) → SIGSEGV, si_code = SEGV_ACCERR (2) /
///                                 SEGV_MAPERR (1) depending on
///                                 PF error-code bit 0 (present).
///                                 si_addr = CR2.
///   #GP (13)        → SIGSEGV, si_code = SI_KERNEL (0x80),
///                                 si_addr = 0.
///   #UD (6)         → SIGILL,  si_code = ILL_ILLOPC (1),
///                                 si_addr = trapping RIP.
///   #AC (17)        → SIGBUS,  si_code = BUS_ADRALN (1),
///                                 si_addr = trapping RIP.
///   #DE/#OF         → SIGFPE,  si_code = FPE_INTDIV (1) for #DE,
///                                            FPE_INTOVF (2) for #OF,
///                                 si_addr = trapping RIP.
///   #BP (3)         → SIGTRAP, si_code = TRAP_BRKPT (1),
///                                 si_addr = trapping RIP.
///   #MF/#XM (16/19) → SIGFPE,  si_code = the exception that is raised and
///                                 not masked (`fpu__exception_code`),
///                                 si_addr = trapping RIP.
///   #BR/#TS (5/10)  → SIGSEGV, #NP/#SS (11/12) → SIGBUS, 9 → SIGFPE:
///                                 si_code = SI_KERNEL, si_addr = 0.
///
/// A tracer may put another signal in the place of the fault's, and that one's
/// frame may be as impossible to write. The SIGSEGV for that is forced in the
/// next round of a loop: Linux queues it (`force_sigsegv`), and `get_signal`
/// takes it. The tracer may do the same to every one of them, so a call from
/// here for each would use up the kernel stack.
pub fn default_sync_signal_delivery(
    ctx: &mut dyn TrapContext,
    vector: u64,
    info: SyncFaultInfo,
) -> bool {
    let (mut vector, mut info) = (vector, info);
    loop {
        match deliver_sync_signal(ctx, vector, info) {
            SyncDelivery::Answered(handled) => return handled,
            SyncDelivery::NoFrame(failed) => {
                reset_unusable_sigsegv(current_task_id(), failed);
                (vector, info) = (13, SyncFaultInfo::default());
            }
        }
    }
}

/// How one round of [`default_sync_signal_delivery`] went.
enum SyncDelivery {
    /// It is over, and this is what it returns.
    Answered(bool),
    /// The frame of this signal, which the tracer chose, could not be written.
    NoFrame(u32),
}

#[cfg(target_arch = "x86_64")]
fn dump_fatal_x86_address_space(fault_va: u64) {
    use core::fmt::Write;
    use narf_memory::x86_64::paging::{PageTable, PageTableEntry, PtFlags, WalkIndices};
    use narf_memory::{PhysAddr, VirtAddr};

    fn entry_at(table: PhysAddr, index: usize) -> Option<PageTableEntry> {
        // A damaged upper entry can name arbitrary physical memory.  Validate
        // that the complete candidate table is reachable through the kernel
        // direct map before dereferencing it in this already-fatal path.
        if !narf_memory::kernel_ram_range_mapped(table, 4096) {
            return None;
        }
        // SAFETY: kernel_ram_range_mapped verified the complete PageTable
        // object is reachable, and WalkIndices fields are all in 0..512.
        Some(unsafe { (*table.kernel_ptr::<PageTable>()).entries[index] })
    }

    let Some(address_space) = narf_scheduler::current_address_space() else {
        let _ = writeln!(narf_console::Writer, "  expected-as=<none>");
        return;
    };
    let root = address_space.root;
    let _ = writeln!(
        narf_console::Writer,
        "  expected-as: id={} root={:#018x} pcid={}",
        address_space.identity(),
        root.raw(),
        address_space.translation_tag()
    );

    let idx = WalkIndices::from_virt(VirtAddr::new(fault_va));
    let Some(pml4e) = entry_at(root, idx.pml4) else {
        let _ = writeln!(narf_console::Writer, "  expected-walk: pml4=<unreachable>");
        return;
    };
    let _ = writeln!(
        narf_console::Writer,
        "  expected-walk: idx={}/{}/{}/{} pml4e={:#018x}",
        idx.pml4,
        idx.pdpt,
        idx.pd,
        idx.pt,
        pml4e.raw()
    );
    if !pml4e.is_present() {
        return;
    }

    let Some(pdpte) = entry_at(pml4e.addr(), idx.pdpt) else {
        let _ = writeln!(narf_console::Writer, "  expected-walk: pdpte=<unreachable>");
        return;
    };
    let _ = writeln!(
        narf_console::Writer,
        "  expected-walk: pdpte={:#018x}",
        pdpte.raw()
    );
    if !pdpte.is_present() || pdpte.flags().contains(PtFlags::HUGE_PAGE) {
        return;
    }

    let Some(pde) = entry_at(pdpte.addr(), idx.pd) else {
        let _ = writeln!(narf_console::Writer, "  expected-walk: pde=<unreachable>");
        return;
    };
    let _ = writeln!(
        narf_console::Writer,
        "  expected-walk: pde={:#018x}",
        pde.raw()
    );
    if !pde.is_present() || pde.flags().contains(PtFlags::HUGE_PAGE) {
        return;
    }

    match entry_at(pde.addr(), idx.pt) {
        Some(pte) => {
            let _ = writeln!(
                narf_console::Writer,
                "  expected-walk: pte={:#018x}",
                pte.raw()
            );
        }
        None => {
            let _ = writeln!(narf_console::Writer, "  expected-walk: pte=<unreachable>");
        }
    }
}

/// `si_code` of the SIGSEGV for a user page fault at `addr`, as Linux's
/// `do_user_addr_fault` (arch/x86/mm/fault.c) and arm64 `__do_page_fault`
/// pick it: `SEGV_MAPERR` (1) when no VMA covers the address
/// (`bad_area_nosemaphore` / `bad_area`), `SEGV_ACCERR` (2) when one does
/// and the access is not permitted (`bad_area_access_error`). Fault
/// handlers branch on this — SpiderMonkey's wasm/JIT handler and crash
/// reporters treat a MAPERR as a wild pointer and an ACCERR as a guard or
/// protection hit.
///
/// An `MADV_GUARD_INSTALL` page is `SEGV_MAPERR` although a VMA covers it:
/// its marker faults `VM_FAULT_SIGSEGV`, which x86 `mm_fault_error` sends to
/// `bad_area_nosemaphore` and arm64 `do_page_fault` reports as MAPERR.
///
/// A protection-key violation never gets here: the trap handler knows of it
/// ([`SyncFaultInfo::pkey`]).
pub(crate) fn page_fault_si_code(addr: u64) -> i32 {
    let va = narf_memory::VirtAddr::new(addr);
    let mapped = current_address_space()
        .is_some_and(|space| space.contains_address(va) && !space.is_guard_page(va));
    if mapped {
        2 /* SEGV_ACCERR */
    } else {
        1 /* SEGV_MAPERR */
    }
}

/// Serial output is line-locked, but a `writeln!` is assembled through several
/// `fmt::Write` calls.  Two simultaneous user crashes can therefore weave
/// their register files together byte-for-byte, destroying the evidence we
/// need to diagnose the first one.  Keep exactly one fatal diagnostic active;
/// a concurrent fatal still gets its normal signal termination but skips the
/// best-effort report.  This is fatal-path-only and never participates in page
/// fault handling or scheduling.
static FATAL_DIAGNOSTIC_ACTIVE: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);

struct FatalDiagnosticGuard;

impl Drop for FatalDiagnosticGuard {
    fn drop(&mut self) {
        FATAL_DIAGNOSTIC_ACTIVE.store(false, core::sync::atomic::Ordering::Release);
    }
}

/// `(si_code, si_addr)` of the signal a user CPU exception raises (see the
/// table above [`default_sync_signal_delivery`]).
fn sync_fault_si(vector: u64, info: &SyncFaultInfo) -> (i32, u64) {
    match vector {
        // The si_code of an x86 #DB is DR6's reason (`get_si_code`), which
        // `deliver_sync_signal` puts in its place.
        1 => (2 /* TRAP_TRACE */, info.addr),
        // BUS_ADRERR (2): "nonexistent physical address" — the page is
        // mapped, but the file behind it could not supply it.
        14 if info.bus => (2, info.addr),
        14 if info.pkey.is_some() => (4 /* SEGV_PKUERR */, info.addr),
        14 => (page_fault_si_code(info.addr), info.addr),
        13 => (0x80 /* SI_KERNEL */, info.addr),
        6 => (1 /* ILL_ILLOPC */, info.addr),
        17 => (1 /* BUS_ADRALN */, info.addr),
        0 => (1 /* FPE_INTDIV */, info.addr),
        4 => (2 /* FPE_INTOVF */, info.addr),
        3 => (1 /* TRAP_BRKPT */, info.addr),
        // On x86 the FPU says which exception it was, and
        // `deliver_sync_signal` puts that in its place.
        16 | 19 => (14 /* FPE_FLTUNK */, info.addr),
        // `do_error_trap` without a code: `force_sig`.
        5 | 9..=12 => (0x80 /* SI_KERNEL */, 0),
        SYNC_HW_BREAKPOINT => (4 /* TRAP_HWBKPT */, info.addr),
        // SI_KERNEL (0x80), not 0: a fault must keep a POSITIVE si_code so the
        // arch siginfo builder writes `si_addr` at the union offset 16 (a
        // non-positive code there means "user/queue-origin" → si_pid instead).
        _ => (0x80, info.addr),
    }
}

/// The debug exceptions arm64 takes from EL0 raise Linux's SIGTRAP: a step
/// `TRAP_TRACE` (`do_el0_softstep`), a hardware breakpoint or watchpoint
/// `TRAP_HWBKPT` (`ptrace_hbptriggered`), at the address the frame gives.
fn smoke_sync_fault_debug_exceptions_are_sigtrap() -> narf_kernel_test::TestResult {
    let info = SyncFaultInfo {
        addr: 0x40_2000,
        bus: false,
        pkey: None,
    };
    if vector_to_signum(SYNC_HW_BREAKPOINT) != Some(SIGTRAP)
        || sync_fault_si(SYNC_HW_BREAKPOINT, &info) != (4, 0x40_2000)
    {
        return narf_kernel_test::TestResult::Fail("a hardware breakpoint is not TRAP_HWBKPT");
    }
    if vector_to_signum(1) != Some(SIGTRAP) || sync_fault_si(1, &info) != (2, 0x40_2000) {
        return narf_kernel_test::TestResult::Fail("a step is not TRAP_TRACE");
    }
    narf_kernel_test::TestResult::Pass
}
narf_kernel_test::kernel_test_in!(
    "userspace/signals",
    smoke_sync_fault_debug_exceptions_are_sigtrap
);

/// Every exception an x86 program can raise has Linux's signal (`exc_bounds`,
/// `exc_segment_not_present`, `exc_stack_segment`, `math_error`, ...), so none
/// of them reaches the kernel's own failure path.
fn smoke_sync_fault_every_user_exception_has_a_signal() -> narf_kernel_test::TestResult {
    let info = SyncFaultInfo {
        addr: 0x40_2000,
        bus: false,
        pkey: None,
    };
    for (vector, signum, code, addr) in [
        (5u64, SIGSEGV, 0x80, 0u64),
        (9, SIGFPE, 0x80, 0),
        (10, SIGSEGV, 0x80, 0),
        (11, SIGBUS, 0x80, 0),
        (12, SIGBUS, 0x80, 0),
        (16, SIGFPE, 14, info.addr),
        (19, SIGFPE, 14, info.addr),
    ] {
        if vector_to_signum(vector) != Some(signum) {
            return narf_kernel_test::TestResult::Fail("an exception has not Linux's signal");
        }
        if sync_fault_si(vector, &info) != (code, addr) {
            return narf_kernel_test::TestResult::Fail("an exception has not Linux's siginfo");
        }
    }
    narf_kernel_test::TestResult::Pass
}
narf_kernel_test::kernel_test_in!(
    "userspace/signals",
    smoke_sync_fault_every_user_exception_has_a_signal
);

/// The task a synchronous fault belongs to: Linux's `current`. A fault
/// taken while this CPU runs a user task is that task's, whatever
/// current-task lookup is installed — kernel tests install fixed-id
/// lookups for the syscalls they drive on the test thread, and a real user
/// task faulting on another CPU meanwhile must not be charged to (and
/// terminate) the test's made-up task. The test thread runs no user task,
/// so its synthetic faults still resolve through the lookup.
fn sync_fault_task() -> u64 {
    if crate::user_task::current_user_task().is_some() {
        let running = narf_scheduler::current_task_id().raw();
        if running != 0 {
            return running;
        }
    }
    current_task_id()
}

/// `force_sig_info_to_task`'s disposition step: the caught handler a
/// forced signal is delivered to, or `None` for the default action. A
/// blocked or ignored signal — or any, with `handler_exit` (Linux
/// `HANDLER_EXIT`) — has its disposition reset to SIG_DFL and is
/// unblocked, so the task cannot mask or ignore its way past it. If nothing
/// handles the signal, init has no protection left, unless it is debugged.
pub(crate) fn force_sig_action(task: u64, signum: u32, handler_exit: bool) -> Option<SigAction> {
    let bit = sig_bit(signum);
    let action = sigaction_lookup_full(task, signum as usize);
    let blocked = signal_mask_of(task) & bit != 0;
    if let Some(action) = action.filter(|a| a.handler > 1 && !blocked && !handler_exit) {
        return Some(action);
    }
    if action.is_some() {
        if let Some(h) = task_map_get(&SIGACTION_TABLE, task) {
            h.lock()[signum as usize].handler = 0;
        }
    }
    if blocked {
        let _ = set_signal_mask_for_task(task, signal_mask_of(task) & !bit);
    }
    if handler_exit || !crate::ptrace::is_traced(task) {
        set_signal_unkillable(task, false);
    }
    None
}

/// `trace_signal_generate` for a signal that the running thread `task` takes at
/// once, without a pending set in between.
fn forced_signal_generated(task: u64, signum: u32, info: &[u8; 128]) {
    let word = |at: usize| i32::from_ne_bytes([info[at], info[at + 1], info[at + 2], info[at + 3]]);
    let what = (word(4), word(8));
    crate::task_events::signal_generated(task, signum, what, false, || SignalResult::Delivered);
}

/// The `si_code` of the floating-point exception the current task just took
/// (`simd`: #XM, else #MF), from its own FPU registers.
#[cfg(target_arch = "x86_64")]
#[cold]
fn current_fp_exception(simd: bool) -> Option<i32> {
    let _ = narf_scheduler::stackful::materialize_current_user_fpu();
    // SAFETY: CPL0 on the task that took the exception, whose registers the
    // call above made live; they stay so until it sleeps.
    unsafe { narf_arch::x86_64::sse::fp_exception(simd) }
}

/// One round of [`default_sync_signal_delivery`].
fn deliver_sync_signal(
    ctx: &mut dyn TrapContext,
    vector: u64,
    info: SyncFaultInfo,
) -> SyncDelivery {
    // An x86 #DB says why it trapped in DR6, read first (`exc_debug_user`):
    // a step, a hardware breakpoint, an icebp, or nothing that raises a
    // signal.
    // Likewise a floating-point exception in the FPU's own registers, and
    // one of which nothing is left there is spurious: the instruction is
    // executed again (`math_error`).
    #[cfg(target_arch = "x86_64")]
    let own_code = match vector {
        1 => match crate::ptrace::debugreg::user_trap_now(ctx) {
            Some(code) => Some(code),
            None => {
                // A perf event's breakpoint can have raised a signal for the
                // return to user mode (`perf_sigtrap`).
                let _ = default_signal_delivery(ctx, SYSCALL_NUM_NONE);
                return SyncDelivery::Answered(true);
            }
        },
        16 | 19 => match current_fp_exception(vector == 19) {
            Some(code) => Some(code),
            None => return SyncDelivery::Answered(true),
        },
        _ => None,
    };
    #[cfg(target_arch = "x86_64")]
    let sync_fault_si = |vector: u64, info: &SyncFaultInfo| {
        let (code, addr) = sync_fault_si(vector, info);
        (own_code.unwrap_or(code), addr)
    };
    let signum = if vector == 14 && info.bus {
        SIGBUS
    } else {
        match vector_to_signum(vector) {
            Some(s) => s,
            None => return SyncDelivery::Answered(false),
        }
    };
    // A tracer sees the fault's own siginfo at the signal-delivery stop
    // (PTRACE_GETSIGINFO): strace prints `--- SIGSEGV {si_code=SEGV_MAPERR,
    // si_addr=...} ---` from it.
    let si_pkey = u64::from(info.pkey.unwrap_or(0));
    let ptrace_info = {
        let (code, addr) = sync_fault_si(vector, &info);
        crate::handlers::ptrace_fault_siginfo(signum, code, addr, si_pkey)
    };
    let task = sync_fault_task();
    // `force_sig_fault` → `force_sig_info_to_task(.., HANDLER_CURRENT)`: a
    // fault signal the task blocked or ignores cannot be dodged. Its
    // disposition goes back to SIG_DFL and it is unblocked before the
    // tracer sees it, so the task dies instead of re-running the faulting
    // instruction for ever (SIG_IGN's handler value is 1: "delivering" it
    // jumped to address 1, which faulted again).
    let forced = force_sig_action(task, signum, false);
    forced_signal_generated(task, signum, &ptrace_info);
    let traced = match trace_forced_signal(ctx, task, signum, ptrace_info, crate::ptrace::At::User)
    {
        ForcedTrace::Done => return SyncDelivery::Answered(true),
        ForcedTrace::NoFrame(failed) => return SyncDelivery::NoFrame(failed),
        ForcedTrace::Deliver(info) => info,
    };
    crate::task_events::signal_delivered(signum, || traced, || forced);
    let action = match forced {
        Some(a) => a,
        None => {
            // No user handler → POSIX default action. CPU exceptions
            // map to Terminate or CoreDump only; Ignore/Stop/Continue
            // never appear in this table. Anything that's neither is
            // a kernel bug — fall through to the panic surface.
            // Diagnostic: a fatal CPU fault with no user handler. Log the
            // cause vector + faulting VA alongside the terminate line so a
            // crash can be symbolized against the process's mmap layout —
            // RIP alone is ambiguous across the many shared libraries a
            // desktop app maps (kwin, Qt, Mesa, glibc/musl, ...).
            if FATAL_DIAGNOSTIC_ACTIVE
                .compare_exchange(
                    false,
                    true,
                    core::sync::atomic::Ordering::Acquire,
                    core::sync::atomic::Ordering::Relaxed,
                )
                .is_ok()
            {
                let _diagnostic_guard = FatalDiagnosticGuard;
                use core::fmt::Write;
                let pid = task_to_pid_raw(task).unwrap_or(task);
                let comm = proc_comm_of(pid).unwrap_or_else(|| alloc::string::String::from("?"));
                let exe = proc_exe_path(pid).unwrap_or_else(|| alloc::string::String::from("?"));
                let cause = match vector {
                    6 => "#UD",
                    13 => "#GP",
                    14 => "#PF",
                    17 => "#AC",
                    0 => "#DE",
                    _ => "fault",
                };
                let _ = writeln!(
                    narf_console::Writer,
                    "fatal-fault: task={} pid={} comm={} sig={} {} vec={} faultva={:x} rip={:x}",
                    task,
                    pid,
                    comm,
                    signum,
                    cause,
                    vector,
                    info.addr,
                    ctx.rip()
                );
                let _ = writeln!(narf_console::Writer, "  exe={}", exe);
                // Dump the GP register file — a faulting instruction's
                // operands (e.g. a corrupted heap/meta pointer in r13/r15)
                // pin whether the fault is a slightly-off pointer (adjacent
                // overwrite / stale TLB) or a wild value (deeper corruption).
                ctx.dump_gprs();
                // Faulting instruction bytes. Decoding the exact deref (e.g.
                // `mov rax,[reg+off]`) pins WHICH register held the NULL base
                // and at WHAT offset — the GPR file above then names the
                // syscall/library return that came back NULL, without an
                // offline symbolize against the (per-boot-biased) app binary.
                {
                    let rip = ctx.rip();
                    let mut ibytes = [0u8; 16];
                    // SAFETY: copy_from_user range-validates the source VA and
                    // SMAP-brackets the read; a bad/partial read just errors.
                    if unsafe { copy_from_user(&mut ibytes, rip) }.is_ok() {
                        let _ = writeln!(narf_console::Writer, "  insn@{:x}={:02x?}", rip, ibytes);
                    } else {
                        let _ = writeln!(narf_console::Writer, "  insn@{:x}=<unreadable>", rip);
                    }
                }
                #[cfg(target_arch = "x86_64")]
                dump_fatal_x86_address_space(info.addr);
                // Dump plausible return addresses off the faulting stack so
                // the CALLER can be symbolized (a leaf like strlen faults with
                // [rsp] == its caller's return address). Print only words that
                // land in an executable window — the ld-musl interp bias
                // (0x4000_0000_0000) or the mmap DSO arena (0x4080_.. up).
                let rsp = ctx.user_rsp();
                let _ = writeln!(narf_console::Writer, "  user-rsp={:x}", rsp);
                {
                    if let Some(info) =
                        proc_task_info(pid, narf_filesystem::procfs::TaskInfoQuery::Maps)
                    {
                        for vma in info.vmas.iter().filter(|vma| vma.executable) {
                            let _ = writeln!(
                                narf_console::Writer,
                                "  exec-vma={:016x}-{:016x} {}",
                                vma.start,
                                vma.end,
                                vma.label
                            );
                        }
                    }
                }
                // The region CONTAINING the faulting address, with its perms
                // — the decisive datum for a #PF. A write (error-code W=1) to a
                // PRESENT page (P=1) whose region shows w=true means WRITE was
                // granted but the leaf PTE was mapped read-only: a page-table
                // permission-derivation bug (the mmap-scalability materializer
                // regressed). A w=false region is a genuine PROT_READ mapping
                // the task wrongly wrote to. This single line disambiguates.
                {
                    if let Some(pinfo) =
                        proc_task_info(pid, narf_filesystem::procfs::TaskInfoQuery::Maps)
                    {
                        match pinfo
                            .vmas
                            .iter()
                            .find(|v| info.addr >= v.start && info.addr < v.end)
                        {
                            Some(vma) => {
                                let _ = writeln!(
                                    narf_console::Writer,
                                    "  fault-vma={:016x}-{:016x} r={} w={} x={} shared={} {}",
                                    vma.start,
                                    vma.end,
                                    vma.readable,
                                    vma.writable,
                                    vma.executable,
                                    vma.shared,
                                    vma.label
                                );
                            }
                            None => {
                                let _ = writeln!(
                                    narf_console::Writer,
                                    "  fault-vma=<no region contains {:x}>",
                                    info.addr
                                );
                            }
                        }
                    }
                }
                for i in 0..96u64 {
                    let mut w = [0u8; 8];
                    // SAFETY: copy_from_user range-validates the source VA and
                    // SMAP-brackets the read; a bad slot just errors out.
                    if unsafe { copy_from_user(&mut w, rsp.wrapping_add(i * 8)) }.is_err() {
                        break;
                    }
                    let v = u64::from_le_bytes(w);
                    // Fatal-path-only raw dump: selector-shaped corruption
                    // often lands outside executable windows, and filtering
                    // those words discards the evidence needed to localize it.
                    let _ = writeln!(narf_console::Writer, "  stk[{}]={:016x}", i, v);
                }
            }
            match default_signal_action(signum) {
                DefaultAction::Terminate => {
                    terminate_current_task(ctx, task, signum, false);
                    // Caller treats `true` as "we handled it, don't panic."
                    return SyncDelivery::Answered(true);
                }
                DefaultAction::CoreDump => {
                    terminate_current_task(ctx, task, signum, true);
                    return SyncDelivery::Answered(true);
                }
                _ => return SyncDelivery::Answered(false),
            }
        }
    };
    // Wave-58: arch trap forwards the faulting address (CR2 / FAR_EL1)
    // via `info.addr`. For #PF that becomes si_addr verbatim. For
    // RIP-flavoured vectors (#UD/#DE/#OF/#BP/#AC) the arch passes
    // RIP through the same field.
    let (si_code, si_addr) = sync_fault_si(vector, &info);
    // Synchronous: not a syscall trap, so restartable_syscall =
    // false (passed via SYSCALL_NUM_NONE to is_restartable_syscall).
    // Synchronous faults carry si_addr, and si_pkey in place of a sigqueue
    // sigval.
    let mut params = build_delivery_params(
        task,
        action,
        signum,
        SYSCALL_NUM_NONE,
        si_code,
        si_addr,
        si_pkey,
        0,
    );
    // As its tracer may have changed it.
    params.set_siginfo_bytes(&traced);
    let interrupted_rsp = ctx.user_rsp();
    let delivered = ctx.deliver_signal(&params);
    if delivered {
        // Push this (sync-fault) frame's sigreturn record. A stack push, not a
        // single-slot write, so a SIGSEGV handler delivered ON TOP of an async
        // handler pops only its own record and leaves the outer one intact —
        // must match deliver_signal's `want_siginfo || force_rt` (SA_SIGINFO=0x4).
        push_sigreturn_record(
            task,
            params.restorer != 0,
            (params.flags & 0x4) != 0 || params.restorer != 0,
            interrupted_rsp,
            params.altstack_sp != 0,
        );
        finish_signal_delivery(task, signum, action);
        return SyncDelivery::Answered(true);
    }
    // The handler's signal frame couldn't be placed — `deliver_signal` only
    // fails here when the target user stack is unwritable, i.e. it overflowed
    // during delivery (classically a SIGSEGV handler that itself faults,
    // walking the stack down one rt_sigframe at a time). Linux's response is
    // `force_sigsegv`: reset the disposition to default and apply it. Returning
    // `false` would instead fall through to the kernel panic surface — taking
    // the whole system down for one runaway user task. Terminate the task so
    // the kernel survives.
    terminate_current_task(ctx, task, signum, false);
    SyncDelivery::Answered(true)
}

/// The `last_siginfo` of a ptrace notification stop (`ptrace_do_notify`):
/// `si_signo = signr` (SIGTRAP, or the stop signal of a PTRACE_EVENT_STOP),
/// `si_code = exit_code` (`SIGTRAP | 0x80` for a TRACESYSGOOD syscall stop,
/// `SIGTRAP | event << 8` for an event), `si_pid` and `si_uid` the stopping
/// task's own, in its own namespaces.
pub(crate) fn ptrace_notify_siginfo(task: u64, signr: u32, exit_code: u32) -> [u8; 128] {
    let mut info = [0u8; 128];
    info[0..4].copy_from_slice(&(signr as i32).to_ne_bytes());
    info[8..12].copy_from_slice(&(exit_code as i32).to_ne_bytes());
    let tid = crate::ptrace::tid_to_pid(task);
    let pid = report_pid_to(task, tid) as u32;
    let uid = uid_to_user(task, read_uidgid(task).uid);
    info[16..20].copy_from_slice(&pid.to_ne_bytes());
    info[20..24].copy_from_slice(&uid.to_ne_bytes());
    info
}

/// `ptrace_signal`'s siginfo for a signal `signr` that the tracer of `task`
/// resumed it with in place of the one it stopped at: SI_USER from the tracer,
/// as `task` sees it.
pub(crate) fn ptrace_injected_siginfo(task: u64, signr: u32) -> [u8; 128] {
    let mut info = [0u8; 128];
    info[0..4].copy_from_slice(&(signr as i32).to_ne_bytes());
    info[8..12].copy_from_slice(&SI_USER.to_ne_bytes());
    if let Some(tracer) = crate::ptrace::tracer_task_of(task) {
        let tid = task_to_linux_tid_raw(tracer).unwrap_or(tracer);
        let pid = report_pid_to(task, tid) as u32;
        let uid = uid_to_user(task, read_uidgid(tracer).uid);
        info[16..20].copy_from_slice(&pid.to_ne_bytes());
        info[20..24].copy_from_slice(&uid.to_ne_bytes());
    }
    info
}

/// `send_signal_locked(signr, info, current, type)` of `ptrace_signal`: the
/// signal that the tracer of the running thread `task` resumed it with waits,
/// as it is blocked or a SIGKILL came first. Back in the pending set `src` it
/// came from, `task`'s own or its process's.
pub(crate) fn requeue_signal(task: u64, src: u64, signr: u32, info: &[u8; 128]) {
    let mut params = SigDeliveryParams {
        signum: signr,
        ..SigDeliveryParams::default()
    };
    params.set_siginfo_bytes(info);
    // All of it goes back: a fault's address and the members past it, the
    // errno, any union a tracer chose. The fields are what the queue's own
    // readers (sigqueue payload checks) look at.
    let mut raw = [0u8; 48];
    raw.copy_from_slice(&info[..48]);
    // The sigqueue payload of a SIGPOLL is its band.
    let pid = match crate::syscall::siginfo_layout(signr, params.si_code) {
        crate::syscall::SiginfoLayout::Poll => params.si_addr as u32,
        _ => params.si_pid,
    };
    let queued = QueuedSiginfo {
        code: params.si_code,
        value: params.si_value,
        pid,
        uid: params.si_uid,
        extra: SiginfoExtra::Raw(raw),
    };
    if src == task {
        let _ = raise_thread_signal(task, signr, GroupSigInfo::Queued(queued));
    } else {
        let _ = raise_group_signal(task, signr, GroupSigInfo::Queued(queued));
    }
}

/// `sigaddset(&child->pending.signal, SIGSTOP)` of `ptrace_init_task`: the new
/// thread `task` starts with `signum` pending, as if sent with no siginfo
/// (`SI_USER` from pid 0).
pub(crate) fn add_pending_signal(task: u64, signum: u32) {
    let info = QueuedSiginfo::generic(SI_USER, 0, 0);
    if let Sent::Raised { was_empty, .. } =
        send_signal(task, task, signum, GroupSigInfo::Queued(info))
    {
        signal_raise_notify(task, signum, was_empty);
    }
}

/// What the tracer made of a signal that the running thread takes at once,
/// without queueing it: a CPU fault's or seccomp's.
enum ForcedTrace {
    /// Deliver it, with this siginfo.
    Deliver([u8; 128]),
    /// The tracer cancelled it, or replaced it and the other signal was taken.
    Done,
    /// The tracer replaced it by this signal, whose frame could not be written.
    NoFrame(u32),
}

/// `ptrace_signal` for the signal `signum` with `info`, which the running thread
/// `task` takes at once; `at` is where its registers are.
fn trace_forced_signal(
    ctx: &mut dyn TrapContext,
    task: u64,
    signum: u32,
    info: [u8; 128],
    at: crate::ptrace::At,
) -> ForcedTrace {
    if !crate::ptrace::is_traced(task) {
        return ForcedTrace::Deliver(info);
    }
    match crate::ptrace::ptrace_signal(ctx, signum, info, task, at) {
        crate::ptrace::Delivery::Cancelled | crate::ptrace::Delivery::Stays => ForcedTrace::Done,
        crate::ptrace::Delivery::Deliver(signr, info) if signr == signum => {
            ForcedTrace::Deliver(info)
        }
        crate::ptrace::Delivery::Deliver(signr, info) => {
            let mut params = SigDeliveryParams {
                signum: signr,
                ..SigDeliveryParams::default()
            };
            params.set_siginfo_bytes(&info);
            match dispatch_signal(ctx, task, signr, task, params, SYSCALL_NUM_NONE, false) {
                Dispatched::Done | Dispatched::Again => ForcedTrace::Done,
                Dispatched::NoFrame => ForcedTrace::NoFrame(signr),
            }
        }
    }
}

/// The `last_siginfo` of a signal-delivery stop for `signum`: the siginfo the
/// signal would have been delivered with, built from its already-dequeued
/// payload. A queue snapshot is not ownership: another consumer may take it.
pub(crate) fn ptrace_signal_siginfo(signum: u32, queued: Option<QueuedSiginfo>) -> [u8; 128] {
    QueuedSiginfo::delivery(signum, queued).siginfo_bytes()
}

/// PTRACE_PEEKSIGINFO's walk of `pending->list`: the siginfo of the `index`th
/// signal queued in pending set `key`, oldest first, whether a sender or a
/// timer queued it. A signal that is pending without its siginfo, as SIGKILL
/// is, is not there.
pub(crate) fn peek_queued_siginfo(key: u64, index: u64) -> Option<[u8; 128]> {
    let queue = PendingQueue::lock(key);
    // By place, whoever queued them.
    let mut queued: narf_lib::tcb_map::TcbMap<u64, (u32, QueuedSiginfo)> = queue
        .infos
        .as_ref()?
        .range((key, 1)..=(key, 64))
        .flat_map(|(&(_, signum), entries)| {
            entries
                .iter()
                .filter(|entry| !entry.lost)
                .map(move |entry| (entry.place, (signum, entry.info)))
        })
        .collect();
    crate::posix_timer::queued_siginfos(&queue, &mut queued);
    drop(queue);
    let &(signum, info) = queued.values().nth(usize::try_from(index).ok()?)?;
    Some(ptrace_signal_siginfo(signum, Some(info)))
}

/// The `last_siginfo` of a synchronous fault's signal-delivery stop.
pub(crate) fn ptrace_fault_siginfo(
    signum: u32,
    si_code: i32,
    si_addr: u64,
    si_value: u64,
) -> [u8; 128] {
    SigDeliveryParams {
        handler: 0,
        restorer: 0,
        signum,
        flags: 0,
        altstack_sp: 0,
        altstack_size: 0,
        restartable_syscall: false,
        si_code,
        si_addr,
        si_value,
        si_pid: 0,
        si_uid: 0,
        prerewound_syscall: false,
        si_raw: None,
    }
    .siginfo_bytes()
}

/// `PF_EXITING`: the thread has started exiting (a zombie, or its group is
/// being torn down). Seccomp's TSYNC skips such threads.
pub(crate) fn task_is_exiting(task: u64) -> bool {
    crate::task::task_get(task).is_none_or(|t| {
        t.state.load(Ordering::Acquire) == crate::task::TASK_ZOMBIE
            || t.group_exiting.load(Ordering::Acquire)
    })
}

/// `force_sig_seccomp(syscall, reason, force_coredump)` — raise SIGSYS for a
/// seccomp `RET_TRAP` (`force_coredump == false`) or `RET_KILL_*`
/// (`true`) on the current task, synchronously, from the syscall it skipped.
///
/// `seccomp_init_siginfo` fills `si_code = SYS_SECCOMP`, `si_call_addr` (the
/// user PC, past the syscall instruction), `si_syscall`, `si_arch` and
/// `si_errno = reason` (the filter's 16-bit data); Chromium's SIGSYS handler
/// rejects the signal unless all of them, and the syscall number in the
/// frame's return register, agree.
///
/// `force_sig_info_to_task` is what makes it *forced*: with
/// `HANDLER_CURRENT`, a blocked or ignored SIGSYS is reset to SIG_DFL and
/// unblocked, so a task cannot dodge a TRAP by masking the signal — it dies
/// instead. `HANDLER_EXIT` (the kill actions) resets it unconditionally.
/// SIGSYS's default action dumps core and takes the whole thread group.
///
/// The caller has already set the syscall's return value to its number
/// (`syscall_rollback`).
/// `force_sig_fault(SIGTRAP, code, addr)` for the running thread `task`, with
/// `errno` in `si_errno` (`force_sig_ptrace_errno_trap`): a trap the kernel
/// makes for a debugger, such as `user_single_step_report` at a stepped
/// system call's exit or a hardware breakpoint. Like Linux's
/// `force_sig_info_to_task`, a blocked or ignored SIGTRAP is unblocked and set
/// to its default first. A `code` of 0 (`SI_USER`) has no address.
pub(crate) fn force_sigtrap(task: u64, code: i32, errno: i32, addr: u64) {
    const SIGTRAP: u32 = 5;
    let mut raw = [0u8; 48];
    raw[0..4].copy_from_slice(&(SIGTRAP as i32).to_ne_bytes());
    raw[4..8].copy_from_slice(&errno.to_ne_bytes());
    raw[8..12].copy_from_slice(&code.to_ne_bytes());
    if code > 0 {
        raw[16..24].copy_from_slice(&addr.to_ne_bytes());
    }
    force_sig_raw(task, SIGTRAP, &raw, false);
}

/// `force_sig_info_to_task(info, task, handler)` for the running thread
/// `task`: queue `signum` with the whole `kernel_siginfo` `raw`, unblocked
/// and not ignored; with `handler_exit` (`force_exit_sig`) its default action,
/// whatever handler the thread has.
pub(crate) fn force_sig_raw(task: u64, signum: u32, raw: &[u8; 48], handler_exit: bool) {
    let _ = force_sig_action(task, signum, handler_exit);
    let code = i32::from_ne_bytes([raw[8], raw[9], raw[10], raw[11]]);
    let info = QueuedSiginfo {
        code,
        value: 0,
        pid: 0,
        uid: 0,
        extra: SiginfoExtra::Raw(*raw),
    };
    let _ = raise_thread_signal(task, signum, GroupSigInfo::Queued(info));
}

pub(crate) fn force_sigsys_seccomp(
    ctx: &mut dyn TrapContext,
    task: u64,
    nr: u32,
    arch: u32,
    data: u16,
    force_coredump: bool,
) {
    const SIGSYS: u32 = 31;
    const SYS_SECCOMP: i32 = 1;
    // This forced, synchronous signal has no pending-queue instance to take.
    // Pass its own siginfo to ptrace instead of consuming an unrelated send.
    let ptrace_info = SigDeliveryParams {
        signum: SIGSYS,
        si_code: SYS_SECCOMP,
        si_addr: ctx.rip(),
        si_value: u64::from(nr) | (u64::from(arch) << 32),
        si_pid: u32::from(data),
        ..Default::default()
    }
    .siginfo_bytes();
    let action = force_sig_action(task, SIGSYS, force_coredump);
    forced_signal_generated(task, SIGSYS, &ptrace_info);
    // A kill action's SIGSYS is `SA_IMMUTABLE`: its tracer does not see it.
    let traced = if force_coredump {
        ptrace_info
    } else {
        let at = crate::ptrace::At::Returned(u64::from(nr));
        match trace_forced_signal(ctx, task, SIGSYS, ptrace_info, at) {
            ForcedTrace::Done => return,
            ForcedTrace::NoFrame(failed) => return force_signal_frame_fault(ctx, failed),
            ForcedTrace::Deliver(info) => info,
        }
    };
    crate::task_events::signal_delivered(SIGSYS, || traced, || action);
    let Some(action) = action else {
        terminate_current_task(ctx, task, SIGSYS, true);
        return;
    };
    // SiginfoLayout::Sys carries `si_syscall` / `si_arch` in `si_value` (the
    // two ints at offsets 24 and 28) and `si_errno` in `si_pid`.
    let mut params = build_delivery_params(
        task,
        action,
        SIGSYS,
        SYSCALL_NUM_NONE,
        SYS_SECCOMP,
        ctx.rip(),
        u64::from(nr) | (u64::from(arch) << 32),
        u32::from(data),
    );
    params.restartable_syscall = false;
    params.set_siginfo_bytes(&traced);
    let interrupted_rsp = ctx.user_rsp();
    if !ctx.deliver_signal(&params) {
        // The frame could not be placed (overflowed stack): `force_sigsegv`'s
        // shape, the task dies rather than running on without its handler.
        terminate_current_task(ctx, task, SIGSYS, true);
        return;
    }
    push_sigreturn_record(
        task,
        params.restorer != 0,
        (params.flags & 0x4) != 0 || params.restorer != 0,
        interrupted_rsp,
        params.altstack_sp != 0,
    );
    finish_signal_delivery(task, SIGSYS, action);
}

// ── Sigaction — record a per-task handler vaddr ────────────────────
//
// Stage-4 round 2: the recorded handler is fired on the trap
// return path of any subsequent int-0x80 from the same task that
// observes a pending signal not blocked by SIGNAL_MASK. See
// `default_signal_delivery` above. Cross-task delivery happens
// when another task calls `Kill` to set a bit in this task's
// pending bitmap.

// Linux _NSIG = 64. The per-task handler array is indexed by signum
// directly (bit-N-=-signal-N, like SIGNAL_PENDING), so slot 0 is the
// never-deliverable null signal and 1..=63 are real signals — RT
// signals (musl SIGRTMIN=35..) included.
// _NSIG = 64 real signals; the handler array is indexed by signum
// directly (slot 0 = the never-delivered null signal), so it needs
// 65 slots to address signal 64.
const NSIG: usize = 65;

/// Linux `sa_flags` bits NARF honours.
pub const SA_NOCLDSTOP: u32 = 0x00_00_00_01;
pub const SA_NOCLDWAIT: u32 = 0x00_00_00_02;
pub const SA_NODEFER: u32 = 0x40_00_00_00;
pub const SA_RESTART: u32 = 0x10_00_00_00;
pub const SA_SIGINFO: u32 = 0x00_00_00_04;
pub const SA_ONSTACK: u32 = 0x08_00_00_00;
pub const SA_RESETHAND: u32 = 0x80_00_00_00;
/// The `sa_flags` that Linux x86 and arm64 know (`UAPI_SA_FLAGS`), with
/// SA_EXPOSE_TAGBITS and SA_RESTORER. `do_sigaction` drops the others, so that a
/// program can find out which ones the kernel supports.
const UAPI_SA_FLAGS: u32 = SA_NOCLDSTOP
    | SA_NOCLDWAIT
    | SA_NODEFER
    | SA_RESTART
    | SA_SIGINFO
    | SA_ONSTACK
    | SA_RESETHAND
    | 0x0000_0800
    | 0x0400_0000;

/// Per-task per-signal action (Linux `struct k_sigaction`), stored as a single
/// struct so a single write covers its fields. The default is SIG_DFL with
/// nothing else set.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct SigAction {
    /// User vaddr of the handler, 1 for SIG_IGN, or 0 for a SIG_DFL whose flags
    /// still count: SA_NOCLDWAIT reaps the children of a parent that left
    /// SIGCHLD at its default.
    pub handler: u64,
    /// User vaddr of the restorer trampoline (for Linux ABI).
    pub restorer: u64,
    /// Linux `sa_flags` (SA_*).
    pub flags: u32,
    /// Signals blocked while the handler runs, SIGKILL and SIGSTOP left out
    /// (`do_sigaction`).
    pub mask: u64,
}

impl SigAction {
    const DEFAULT: Self = Self {
        handler: 0,
        restorer: 0,
        flags: 0,
        mask: 0,
    };
}

/// A thread group's shared signal-handler table — Linux
/// `sighand_struct`. Held by `Arc` so CLONE_SIGHAND/CLONE_THREAD
/// children observe the LIVE table (a handler installed by any thread
/// is instantly visible to all siblings), while plain fork deep-copies.
pub type SigHand = alloc::sync::Arc<narf_lib::sync::IrqSafeSpinLock<[SigAction; NSIG]>>;

fn new_sighand() -> SigHand {
    alloc::sync::Arc::new(narf_lib::sync::IrqSafeSpinLock::new(
        [SigAction::DEFAULT; NSIG],
    ))
}

// Linux reaches `current->sighand` directly and then takes only that
// thread-group's siglock. Keep the compatibility registry sharded by task id
// so unrelated processes installing or delivering signals never bounce one
// global registry lock between CPUs. The inner SigHand remains the authority
// for CLONE_SIGHAND serialization.
static SIGACTION_TABLE: TaskMapTable<SigHand> = [const { TaskMapShard::new() }; TASK_MAP_SHARDS];

/// Get (or create) `task`'s sighand reference. The `Arc` clone lets
/// callers operate on the table after the registry lock is released;
/// lock ordering is always the task's registry shard → inner sighand.
fn sighand_of(task: u64) -> Option<SigHand> {
    let mut g = SIGACTION_TABLE[task_map_shard(task)].map.lock();
    let map = g.as_mut()?;
    Some(map.entry(task).or_insert_with(new_sighand).clone())
}

/// Initialise the per-task sigaction registry. Boot calls this once
/// before any user task can issue `Syscall::Sigaction`.
pub fn sigaction_init() {
    task_map_init(&SIGACTION_TABLE);
}

/// fork(2) inheritance: DEEP-copy `parent`'s handler table to `child`
/// (a post-fork sigaction() in one process must not affect the other).
/// POSIX: handlers are inherited; pending signals are not.
pub fn sigaction_fork(parent: u64, child: u64) {
    let snapshot = task_map_get(&SIGACTION_TABLE, parent).map(|h| *h.lock());
    if let Some(v) = snapshot {
        task_map_set(
            &SIGACTION_TABLE,
            child,
            alloc::sync::Arc::new(narf_lib::sync::IrqSafeSpinLock::new(v)),
        );
    }
}

/// CLONE_SIGHAND / CLONE_THREAD inheritance: `child` SHARES `parent`'s
/// live handler table (Linux `sighand_struct` refcount semantics). A
/// handler installed by either is immediately visible to both — what
/// pthreads rely on (musl installs its setxid/cancel handlers once,
/// from one thread, for the whole group).
pub fn sigaction_share(parent: u64, child: u64) {
    if let Some(h) = sighand_of(parent) {
        task_map_set(&SIGACTION_TABLE, child, h);
    }
}

/// execve(2) handler reset (POSIX §2.4.3): a successful exec resets every
/// CAUGHT signal (one with a real handler function) to SIG_DFL, because the
/// handler's code address belonged to the OLD image and is meaningless — often
/// unmapped — in the new one. Signals set to SIG_IGN stay ignored; SIG_DFL
/// (a `None` slot) stays default. The signal MASK and pending set are NOT
/// touched (POSIX preserves them across exec).
///
/// Without this, a child that inherited a handler across fork (e.g. busybox
/// `sh`'s SIGCHLD handler) and then exec'd a different binary would, on the
/// next delivery of that signal, jump to the stale handler vaddr — a wild
/// branch into whatever (if anything) is mapped there in the new image.
/// The flags and the mask go with it, those of an ignored signal too
/// (`flush_signal_handlers`). A clone with CLONE_CLEAR_SIGHAND does the same to
/// its child.
///
/// Also UNSHARES the table (fresh `Arc`), mirroring Linux's
/// `unshare_sighand` in execve: the post-exec image must not keep a
/// live handler table shared with pre-exec CLONE_SIGHAND siblings.
pub fn sigaction_exec_reset(task: u64) {
    let snapshot = task_map_get(&SIGACTION_TABLE, task).map(|h| *h.lock());
    if let Some(mut v) = snapshot {
        for slot in v.iter_mut() {
            *slot = SigAction {
                handler: u64::from(slot.handler == 1),
                ..SigAction::DEFAULT
            };
        }
        task_map_set(
            &SIGACTION_TABLE,
            task,
            alloc::sync::Arc::new(narf_lib::sync::IrqSafeSpinLock::new(v)),
        );
    }
}

/// Reset the registry — test hook.
#[doc(hidden)]
pub fn __test_sigaction_reset() {
    task_map_init(&SIGACTION_TABLE);
}

/// Test hook: install a handler vaddr for `(task, signum)` directly,
/// through the same shared-sighand path a real `rt_sigaction` uses.
#[doc(hidden)]
pub fn __test_set_sigaction(task: u64, signum: usize, handler: u64) {
    __test_set_sigaction_flags(task, signum, handler, 0);
}

/// Test hook: like `__test_set_sigaction` but with an explicit
/// `sa_flags` (e.g. `SA_RESTART`), so a test can exercise the
/// restart / altstack / siginfo delivery decisions.
#[doc(hidden)]
pub fn __test_set_sigaction_flags(task: u64, signum: usize, handler: u64, flags: u32) {
    if let Some(h) = sighand_of(task) {
        h.lock()[signum] = SigAction {
            handler,
            flags,
            ..SigAction::DEFAULT
        };
    }
}

/// Diagnostic: peek the recorded handler vaddr for `(task, signum)`.
/// Returns `None` if no handler is registered.
pub fn sigaction_lookup(task: u64, signum: usize) -> Option<u64> {
    sigaction_lookup_full(task, signum)
        .map(|a| a.handler)
        .filter(|&handler| handler != 0)
}

/// Diagnostic: peek the full `SigAction` for `(task, signum)` —
/// handler + flags, or `None` for a SIG_DFL with nothing else set. Used by
/// the signal delivery path to know whether to honour SA_ONSTACK /
/// SA_SIGINFO / SA_NODEFER.
pub fn sigaction_lookup_full(task: u64, signum: usize) -> Option<SigAction> {
    if signum >= NSIG {
        return None;
    }
    let h = task_map_get(&SIGACTION_TABLE, task)?;
    let action = h.lock()[signum];
    (action != SigAction::DEFAULT).then_some(action)
}

/// The sharded registry must preserve both levels of Linux signal-handler
/// identity: distinct tasks remain isolated even when their ids collide in a
/// shard, while CLONE_SIGHAND aliases one live table across different shards.
#[cfg(feature = "kernel-test")]
fn smoke_sigaction_shards_preserve_inheritance() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;

    const PARENT: u64 = 0x5a00;
    const SAME_SHARD: u64 = PARENT + TASK_MAP_SHARDS as u64;
    const SHARED_CHILD: u64 = PARENT + 1;
    const FORK_CHILD: u64 = PARENT + 2;
    const SIGUSR1: usize = 10;

    __test_sigaction_reset();
    __test_set_sigaction(PARENT, SIGUSR1, 0x1111);
    __test_set_sigaction(SAME_SHARD, SIGUSR1, 0x2222);
    if sigaction_lookup(PARENT, SIGUSR1) != Some(0x1111)
        || sigaction_lookup(SAME_SHARD, SIGUSR1) != Some(0x2222)
    {
        __test_sigaction_reset();
        return TestResult::Fail("same-shard sighands aliased");
    }

    sigaction_share(PARENT, SHARED_CHILD);
    sigaction_fork(PARENT, FORK_CHILD);
    __test_set_sigaction(SHARED_CHILD, SIGUSR1, 0x3333);
    if sigaction_lookup(PARENT, SIGUSR1) != Some(0x3333) {
        __test_sigaction_reset();
        return TestResult::Fail("cross-shard CLONE_SIGHAND did not stay live");
    }
    if sigaction_lookup(FORK_CHILD, SIGUSR1) != Some(0x1111) {
        __test_sigaction_reset();
        return TestResult::Fail("cross-shard fork did not retain an independent copy");
    }

    __test_sigaction_reset();
    TestResult::Pass
}
#[cfg(feature = "kernel-test")]
narf_kernel_test::kernel_test_in!("userspace", smoke_sigaction_shards_preserve_inheritance);

/// `signal_fork` copies the handler table DEEP (a handler installed by
/// the child afterwards does not reach the parent) and seeds the child's
/// mask from the parent — without clobbering a mask the child already
/// established (the musl `__restore_sigs` hazard in `signal_mask_fork`).
#[cfg(feature = "kernel-test")]
fn smoke_signal_fork_copies_handlers_and_seeds_mask() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;

    const PARENT: u64 = 0x5b00;
    const CHILD: u64 = 0x5b01;
    const SEEDED_CHILD: u64 = 0x5b02;
    const SIGUSR1: usize = 10;

    __test_sigaction_reset();
    signal_bits_clear(&SIGNAL_MASK);
    __test_set_sigaction(PARENT, SIGUSR1, 0x2222);
    set_signal_mask_for_task(PARENT, 1 << SIGUSR1);
    let parent_mask = signal_mask_of(PARENT);

    signal_fork(PARENT, CHILD);
    if sigaction_lookup(CHILD, SIGUSR1) != Some(0x2222) {
        __test_sigaction_reset();
        signal_bits_clear(&SIGNAL_MASK);
        return TestResult::Fail("signal_fork did not copy the handler table");
    }
    if signal_mask_of(CHILD) != parent_mask {
        __test_sigaction_reset();
        signal_bits_clear(&SIGNAL_MASK);
        return TestResult::Fail("signal_fork did not seed the child's mask");
    }
    __test_set_sigaction(CHILD, SIGUSR1, 0x3333);
    if sigaction_lookup(PARENT, SIGUSR1) != Some(0x2222) {
        __test_sigaction_reset();
        signal_bits_clear(&SIGNAL_MASK);
        return TestResult::Fail("forked handler table was shared, not copied");
    }

    set_signal_mask_for_task(SEEDED_CHILD, 1 << 5);
    let seeded = signal_mask_of(SEEDED_CHILD);
    signal_fork(PARENT, SEEDED_CHILD);
    if signal_mask_of(SEEDED_CHILD) != seeded {
        __test_sigaction_reset();
        signal_bits_clear(&SIGNAL_MASK);
        return TestResult::Fail("signal_fork clobbered an established child mask");
    }

    __test_sigaction_reset();
    signal_bits_clear(&SIGNAL_MASK);
    TestResult::Pass
}
#[cfg(feature = "kernel-test")]
narf_kernel_test::kernel_test_in!(
    "userspace",
    smoke_signal_fork_copies_handlers_and_seeds_mask
);

// ── Sockets — POSIX shims over the SocketOp dispatcher ───────────
//
// Both POSIX-shaped syscalls (sys_socket / sys_bind / ...) and the
// future ZC ring opcodes call into `socket::SocketFile::dispatch_op`.
// Per the design doc: kernel surface stays small, libc translates
// POSIX sockaddr_* unions in/out, the dispatcher owns per-family
// state.

fn socket_from_file_ops(
    ops: alloc::sync::Arc<dyn narf_filesystem::FileOps>,
) -> Option<alloc::sync::Arc<crate::socket::SocketFile>> {
    if !ops
        .as_any()
        .is_some_and(|ops| ops.is::<crate::socket::SocketFile>())
    {
        return None;
    }
    let raw = alloc::sync::Arc::into_raw(ops);
    // SAFETY: `as_any().is::<SocketFile>()` above proves the erased allocation
    // contains a `SocketFile`. `Arc::into_raw` transfers exactly one strong
    // reference; casting away the now-validated trait metadata recovers the
    // original concrete data pointer, and `from_raw` takes ownership of that
    // same reference count.
    Some(unsafe { alloc::sync::Arc::from_raw(raw as *const crate::socket::SocketFile) })
}

fn current_socket(fd: u32) -> Option<alloc::sync::Arc<crate::socket::SocketFile>> {
    let task = current_task_id();
    fd::with_table(task, |t| t.get(fd).map(|entry| entry.ops.clone()))
        .flatten()
        .and_then(socket_from_file_ops)
}

/// Resolve a socket descriptor without collapsing Linux's two descriptor
/// errors.  `current_socket()` predates exact errno reporting and returns
/// `None` for both an absent slot and a live non-socket file; send-family
/// syscalls must distinguish those as `EBADF` and `ENOTSOCK` respectively.
pub(crate) fn current_socket_result(
    fd: u32,
) -> Result<alloc::sync::Arc<crate::socket::SocketFile>, i64> {
    let task = current_task_id();
    let file = fd::lookup(task, fd).ok_or(EBADF)?;
    socket_from_file_ops(file.ops).ok_or(ENOTSOCK)
}

/// Install the kernel-held admin authority returned by a successful stack
/// attach onto one of the calling task's route-netlink sockets.
///
/// This is deliberately an internal launcher/attach bridge, not a Linux
/// syscall: no raw capability representation crosses userspace, and fd lookup
/// is confined to the current task's table.
pub fn delegate_stack_admin_to_route_socket(
    fd: u32,
    reply: &narf_net::StackAttachReply,
) -> Result<(), crate::socket::SockError> {
    let task = current_task_id();
    let entry = fd::with_table(task, |table| table.get(fd).cloned())
        .flatten()
        .ok_or(crate::socket::SockError::BadFd)?;
    let socket = entry
        .ops
        .as_any()
        .and_then(|ops| ops.downcast_ref::<crate::socket::SocketFile>())
        .ok_or(crate::socket::SockError::BadFd)?;
    if socket.protocol != crate::socket::NETLINK_ROUTE {
        return Err(crate::socket::SockError::InvalidArg);
    }
    socket.delegate_netlink_admin(reply.admin.clone())
}

/// Launcher bridge for a delegated nl80211 control socket. The same
/// interface-bound stack authority is accepted by route and generic
/// netlink; neither protocol acquires authority merely by opening a socket.
pub fn delegate_stack_admin_to_generic_socket(
    fd: u32,
    reply: &narf_net::StackAttachReply,
) -> Result<(), crate::socket::SockError> {
    let socket = current_socket(fd).ok_or(crate::socket::SockError::BadFd)?;
    if socket.protocol != crate::socket::NETLINK_GENERIC {
        return Err(crate::socket::SockError::InvalidArg);
    }
    socket.delegate_netlink_admin(reply.admin.clone())
}

/// Transfer kernel-held namespace firewall authority to one of the calling
/// task's NETLINK_NETFILTER sockets. Raw capability slots never cross the
/// userspace ABI.
pub fn delegate_netfilter_admin_to_socket(
    fd: u32,
    admin: narf_net::netfilter::NetfilterAdminHandle,
) -> Result<(), crate::socket::SockError> {
    let task = current_task_id();
    let entry = fd::with_table(task, |table| table.get(fd).cloned())
        .flatten()
        .ok_or(crate::socket::SockError::BadFd)?;
    let socket = entry
        .ops
        .as_any()
        .and_then(|ops| ops.downcast_ref::<crate::socket::SocketFile>())
        .ok_or(crate::socket::SockError::BadFd)?;
    socket.delegate_netfilter_admin(admin)
}

// ── Pointer-keyed Arc side-tables (epoll / timerfd / signalfd / memfd),
// sharded ───────────────────────────────────────────────────────────
//
// Each recovers a concrete `Arc<T>` from a `dyn FileOps` pointer. They sit on
// hot syscall paths (for example `EPOLL_ARCS` on every epoll_wait/ctl), so a
// single global lock bounced one cache line between every CPU. Shard 64-way by
// the pointer key (same transform as the signal / futex tables) so unrelated
// fds no longer contend.
const ARC_SHARDS: usize = 64;

#[repr(align(64))]
struct ArcShard<T> {
    map: narf_lib::sync::IrqSafeSpinLock<
        Option<alloc::collections::BTreeMap<usize, alloc::sync::Weak<T>>>,
    >,
}

impl<T> ArcShard<T> {
    const fn new() -> Self {
        Self {
            map: narf_lib::sync::IrqSafeSpinLock::new(None),
        }
    }
}

type ArcShardTable<T> = [ArcShard<T>; ARC_SHARDS];

#[inline]
fn arc_shard_idx(key: usize) -> usize {
    // Heap allocations are aligned, so the low bits carry no entropy — shift
    // them out before masking to spread keys across shards.
    (key >> 4) & (ARC_SHARDS - 1)
}

fn arc_shard_register<T>(table: &ArcShardTable<T>, arc: &alloc::sync::Arc<T>) {
    let key = alloc::sync::Arc::as_ptr(arc) as usize;
    let mut g = table[arc_shard_idx(key)].map.lock();
    g.get_or_insert_with(alloc::collections::BTreeMap::new)
        .insert(key, alloc::sync::Arc::downgrade(arc));
}

/// Resolve a pointer key back to its live `Arc<T>`, pruning a dead `Weak`
/// entry (the last fd dropped, the allocation may be freed/reused) so the map
/// can't grow unbounded and a reused address can't resolve to a stale object.
fn arc_shard_get<T>(table: &ArcShardTable<T>, key: usize) -> Option<alloc::sync::Arc<T>> {
    let mut g = table[arc_shard_idx(key)].map.lock();
    let map = g.as_mut()?;
    match map.get(&key)?.upgrade() {
        Some(arc) => Some(arc),
        None => {
            map.remove(&key);
            None
        }
    }
}

/// Import a MANDATORY user sockaddr for bind/connect, distinguishing Linux's
/// two `move_addr_to_kernel` errors: an `addrlen` outside
/// `[0, sizeof(sockaddr_storage)]` (or too short to hold `sa_family_t`) is
/// -EINVAL, and a faulting copy is -EFAULT.
fn copy_user_addr_result(ptr: u64, raw_len: u64) -> Result<crate::socket::SockAddr, i64> {
    let len = raw_len as i32;
    // move_addr_to_kernel: ulen < 0 || ulen > sizeof(sockaddr_storage) → EINVAL.
    if !(0..=128).contains(&len) {
        return Err(EINVAL);
    }
    let mut buf = alloc::vec![0u8; len as usize];
    if len != 0 {
        // SAFETY: copy_from_user range-validates the whole address (catching a
        // NULL or faulting ptr) and SMAP-brackets the read.
        unsafe { copy_from_user(&mut buf, ptr) }.map_err(|_| EFAULT)?;
    }
    if len < 2 {
        return Err(EINVAL); // no room for a complete sa_family_t
    }
    Ok(crate::socket::SockAddr {
        family: u16::from_le_bytes([buf[0], buf[1]]),
        body: buf[2..].to_vec(),
    })
}

/// Linux `move_addr_to_user`: report a kernel sockaddr to a user
/// `(sockaddr *, socklen_t *)` pair. `get_user(len, ulen)` faults → -EFAULT,
/// `len < 0` → -EINVAL, then `min(len, klen)` bytes are copied (-EFAULT on a
/// fault) and the FULL `klen` is stored back so a caller can detect
/// truncation. `None` reports an empty address (`klen == 0`), as a
/// connection-oriented protocol that fills no `msg_name` does.
fn move_addr_to_user(
    addr: Option<&crate::socket::SockAddr>,
    uaddr: u64,
    ulen: u64,
) -> Result<(), i64> {
    let mut len_raw = [0u8; 4];
    // SAFETY: copy_from_user range-validates `ulen` (NULL included) and
    // SMAP-brackets the read.
    unsafe { copy_from_user(&mut len_raw, ulen) }.map_err(|_| EFAULT)?;
    let len = i32::from_ne_bytes(len_raw);
    if len < 0 {
        return Err(EINVAL);
    }
    let encoded = addr.map(|a| {
        let mut out = alloc::vec::Vec::with_capacity(2 + a.body.len());
        out.extend_from_slice(&a.family.to_ne_bytes());
        out.extend_from_slice(&a.body);
        out
    });
    let encoded = encoded.as_deref().unwrap_or(&[]);
    let n = core::cmp::min(len as usize, encoded.len());
    // SAFETY: copy_to_user range-validates `uaddr` and SMAP-brackets the write.
    if n != 0 && unsafe { copy_to_user(uaddr, &encoded[..n]) }.is_err() {
        return Err(EFAULT);
    }
    // SAFETY: as above, for the 4-byte length out-parameter.
    unsafe { copy_to_user(ulen, &(encoded.len() as u32).to_ne_bytes()) }.map_err(|_| EFAULT)?;
    Ok(())
}

/// Return the listener's shared open-file-description `O_NONBLOCK` state.
///
/// `SocketFile` is shared across dup, exec remapping, and SCM_RIGHTS while an
/// `FdEntry` is only a descriptor-slot snapshot. Prefer the shared state so a
/// transferred systemd activation socket cannot accidentally become blocking;
/// retain the slot bit as a compatibility fallback for older construction
/// paths that populated only `FdEntry::status_flags`.
fn socket_listener_nonblock(task: u64, fd: u32, socket: &crate::socket::SocketFile) -> bool {
    socket.is_nonblock()
        || fd::with_table(task, |table| {
            table
                .status_flags(fd)
                .is_some_and(|flags| flags & crate::fd::O_NONBLOCK != 0)
        })
        .unwrap_or(false)
}

pub(crate) fn __test_socket_listener_nonblock(fd: u32) -> bool {
    let task = current_task_id();
    current_socket(fd).is_some_and(|socket| socket_listener_nonblock(task, fd, socket.as_ref()))
}

fn accept_common(ctx: &mut dyn TrapContext, flags: u32) {
    let args = *ctx.args();
    let fd = args.arg0 as u32;
    let addr_out = args.arg1;
    let addr_len_out = args.arg2;
    // Linux accept4 error ORDER (net/socket.c): __sys_accept4 does
    // `fd_empty → -EBADF` FIRST, then __sys_accept4_file checks
    // `flags & ~(SOCK_CLOEXEC|SOCK_NONBLOCK) → -EINVAL` BEFORE
    // `sock_from_file → -ENOTSOCK`. So: EBADF, then EINVAL, then ENOTSOCK. A
    // full descriptor table on the new fd → -EMFILE; the accept op → -EAGAIN/…
    // (plain accept passes flags=0, so the flag check is a no-op there.)
    let flags_bad = flags & !(crate::fd::O_CLOEXEC | crate::fd::O_NONBLOCK) != 0;
    let sock = match current_socket_result(fd) {
        Ok(s) => {
            if flags_bad {
                ctx.set_return(errno_ret(EINVAL)); // -EINVAL (flags)
                return;
            }
            s
        }
        // EBADF (absent fd) is reported regardless of the flags.
        Err(9) => {
            ctx.set_return(errno_ret(EBADF)); // -EBADF
            return;
        }
        // A present non-socket fd: the flag check precedes -ENOTSOCK in Linux.
        Err(88) => {
            if flags_bad {
                ctx.set_return(errno_ret(EINVAL)); // -EINVAL (flags)
            } else {
                ctx.set_return(errno_ret(ENOTSOCK)); // -ENOTSOCK
            }
            return;
        }
        Err(errno) => {
            ctx.set_return(SyscallReturn::ok((-errno) as u64));
            return;
        }
    };
    // SO_RCVTIMEO bounds a blocking accept (`inet_csk_accept` /
    // `unix_accept` wait `sock_rcvtimeo`); pick up this call's deadline if
    // it is re-executing.
    let mut resumed = handler_sys_socket_recv::sock_timeo_take(ctx, &sock);
    // Linux sleeps inside the call (`inet_csk_wait_for_connect`,
    // `skb_recv_datagram` in `unix_accept`) and takes the connection once
    // woken; it does not return to user mode to issue the call again. musl's
    // `accept()` does not retry -EAGAIN on a blocking fd, so a blocking
    // listener must not surface it.
    let accepted = loop {
        let result = sock.dispatch_op(crate::socket::SocketOp::Accept);
        if !matches!(
            result,
            crate::socket::SocketOpResult::Err(crate::socket::SockError::WouldBlock)
        ) || socket_listener_nonblock(current_task_id(), fd, sock.as_ref())
        {
            break result;
        }
        match handler_sys_socket_recv::socket_wait_in_place(
            ctx,
            &sock,
            narf_filesystem::POLL_IN,
            sock.rcvtimeo(),
            resumed,
            EAGAIN,
        ) {
            Some(deadline) => resumed = deadline,
            None => return,
        }
    };
    match accepted {
        crate::socket::SocketOpResult::Accepted { socket, peer } => {
            // `__sys_accept4_file`: when `upeer_sockaddr` is non-NULL the peer
            // name is reported through `move_addr_to_user` BEFORE the new fd
            // is installed; a faulting addrlen/address (-EFAULT) or a negative
            // *addrlen (-EINVAL) fails the call and the connection is dropped.
            // AF_ALG has no getname (`sock_no_getname`): asking for the
            // peer fails the accept with -ECONNABORTED and drops the new
            // socket.
            if addr_out != 0 && socket.domain == crate::socket::AF_ALG {
                ctx.set_return(errno_ret(ECONNABORTED));
                return;
            }
            if addr_out != 0 {
                let peer = peer.or_else(|| socket.peer_addr()).or_else(|| {
                    // `unix_getname(peer=2)` of an unbound client: family only.
                    (socket.domain == crate::socket::AF_UNIX).then(|| crate::socket::SockAddr {
                        family: crate::socket::AF_UNIX,
                        body: alloc::vec::Vec::new(),
                    })
                });
                if let Err(errno) = move_addr_to_user(peer.as_ref(), addr_out, addr_len_out) {
                    ctx.set_return(errno_ret(errno));
                    return;
                }
            }
            // accept4 flag bits: SOCK_NONBLOCK marks the new endpoint
            // non-blocking; SOCK_CLOEXEC sets FD_CLOEXEC on the slot.
            let nonblock = flags & crate::fd::O_NONBLOCK != 0;
            if nonblock {
                socket.set_nonblock(true);
            }
            let fd_flags = if flags & crate::fd::O_CLOEXEC != 0 {
                crate::fd::FD_CLOEXEC
            } else {
                0
            };
            let status_flags = crate::fd::O_RDWR | if nonblock { crate::fd::O_NONBLOCK } else { 0 };
            let task = current_task_id();
            // Pairs with UNIXENQ (socket.rs Connect): stamps when the
            // listener's owner finally accept()ed, so connect→accept
            // latency is measurable from the serial log.
            #[cfg(any(feature = "syscall-trace", feature = "unix-latency-trace"))]
            {
                use core::fmt::Write as _;
                let comm = proc_comm_of_task(task).unwrap_or_default();
                if crate::syscall::unix_latency_line_wanted(&comm) {
                    let _ = writeln!(
                        narf_console::ConsoleOnlyWriter,
                        "UNIXACC ms={} by={} lfd={}",
                        narf_scheduler::narf_time::monotonic_ns() / 1_000_000,
                        comm,
                        fd,
                    );
                }
            }
            let new_fd = match fd::install(
                task,
                crate::fd::FdEntry {
                    ops: socket,
                    offset: 0,
                    flags: fd_flags,
                    status_flags,
                },
            ) {
                Some(n) => n,
                None => {
                    // `net/socket.c::__sys_accept4_file`:
                    // `newfd = get_unused_fd_flags(flags);
                    //  if (unlikely(newfd < 0)) return newfd;`
                    // -EMFILE, and it matters more here than almost anywhere:
                    // an accept loop at its descriptor limit must shed the
                    // connection and keep serving, which is what EMFILE tells
                    // it to do. EPERM reads as a permission fault and takes
                    // the server down instead.
                    ctx.set_return(errno_ret(EMFILE)); // -EMFILE
                    return;
                }
            };
            ctx.set_return(SyscallReturn::ok(new_fd as u64));
        }
        crate::socket::SocketOpResult::Err(crate::socket::SockError::WouldBlock) => {
            // Only a non-blocking listener leaves the loop above with no
            // pending connection.
            ctx.set_return(errno_ret(EAGAIN));
        }
        crate::socket::SocketOpResult::Err(e) => {
            ctx.set_return(SyscallReturn::ok((-(e.errno() as i64)) as u64));
        }
        _ => ctx.set_return(errno_ret(EINVAL)), // -EINVAL (unreachable)
    }
}

/// Send-time `SOL_SOCKET` ancillary state imported from one `msghdr`.
struct ScmSendAncillary {
    fds: alloc::vec::Vec<crate::socket::ScmRightsFile>,
    cred: Option<crate::socket::Ucred>,
    /// The `SOL_IP` and `SOL_IPV6` records, which a UDP send path applies.
    ip: crate::socket::SendIpCmsg,
    /// What `udp_cmsg_send` makes of the `SOL_UDP` records: `None` when there
    /// are none, `Ok(gso_size)` from the last `UDP_SEGMENT`, or the -EINVAL
    /// of the first malformed one. A UDP send path applies it after its
    /// address checks, where Linux parses it.
    udp_gso: Option<Result<u16, i64>>,
    /// Hardware launch time in nanoseconds supplied via `SCM_TXTIME` (61).
    txtime: Option<u64>,
    /// The record flags of the last `SO_TIMESTAMPING_OLD` / `_NEW` record
    /// (`__sock_cmsg_send`, already checked against
    /// `SOF_TIMESTAMPING_TX_RECORD_MASK`).
    tsflags: Option<u32>,
    /// The `SCM_TS_OPT_ID` key; whether the socket may take one is the
    /// send path's check.
    ts_opt_id: Option<u32>,
    /// `sockc.priority` from an `SO_PRIORITY` cmsg (`__sock_cmsg_send`).
    priority: Option<u32>,
    /// kTLS `tls_process_cmsg`: the last `TLS_SET_RECORD_TYPE`, or the
    /// -EINVAL of the first malformed `SOL_TLS` record.
    tls: Option<Result<u8, i64>>,
}

/// Parse Linux `SOL_SOCKET` send control messages. `SCM_RIGHTS` descriptors
/// are resolved in the sender's table and explicit `SCM_CREDENTIALS` are
/// authenticated before any payload is published.
fn parse_scm_send_ancillary(ctrl_ptr: u64, ctrl_len: usize) -> Result<ScmSendAncillary, i64> {
    if ctrl_len == 0 {
        return parse_send_ancillary(&[]);
    }
    if ctrl_ptr == 0 {
        return Err(EFAULT);
    }
    if ctrl_len > MAX_USER_COPY {
        return Err(EINVAL);
    }
    // `____sys_sendmsg` reports a failed `sock_kmalloc` as ENOBUFS.
    let mut ctrl = MessageBuffer::<64>::try_new(ctrl_len).map_err(|_| ENOBUFS)?;
    // SAFETY: ctrl sized to ctrl_len; copy_from_user range-validates + SMAP.
    if unsafe { copy_from_user(&mut ctrl, ctrl_ptr) }.is_err() {
        return Err(EFAULT);
    }
    parse_send_ancillary(&ctrl)
}

/// Those of the control messages `ctrl` that are about IP, or the errno of a bad one.
pub(crate) fn ip_messages(ctrl: &[u8]) -> Result<crate::socket::SendIpCmsg, i64> {
    parse_send_ancillary(ctrl).map(|said| said.ip)
}

/// What the control messages `ctrl` say.
#[inline(never)]
fn parse_send_ancillary(ctrl: &[u8]) -> Result<ScmSendAncillary, i64> {
    const SOL_SOCKET: i32 = 1;
    const SCM_RIGHTS: i32 = 1;
    const SCM_CREDENTIALS: i32 = 2;
    const SCM_TXTIME: i32 = 61;
    const SO_PRIORITY: i32 = 12;
    const SO_MARK: i32 = 36;
    const CAP_NET_ADMIN: u32 = 12;
    const CAP_NET_RAW: u32 = 13;
    const SCM_MAX_FD: usize = 253;
    const SOL_UDP: i32 = 17;
    // struct cmsghdr { u64 cmsg_len; i32 cmsg_level; i32 cmsg_type; } = 16 B.
    let mut out = ScmSendAncillary {
        fds: alloc::vec::Vec::new(),
        cred: None,
        ip: crate::socket::SendIpCmsg::default(),
        udp_gso: None,
        txtime: None,
        tsflags: None,
        ts_opt_id: None,
        priority: None,
        tls: None,
    };
    let ctrl_len = ctrl.len();
    let task = current_task_id();
    // Walk cmsg records (8-byte aligned).
    let mut off = 0usize;
    while off + 16 <= ctrl_len {
        let cmsg_len = u64::from_le_bytes(ctrl[off..off + 8].try_into().unwrap()) as usize;
        let level = i32::from_le_bytes(ctrl[off + 8..off + 12].try_into().unwrap());
        let ctype = i32::from_le_bytes(ctrl[off + 12..off + 16].try_into().unwrap());
        let Some(end) = off.checked_add(cmsg_len) else {
            return Err(EINVAL);
        };
        if cmsg_len < 16 || end > ctrl_len {
            return Err(EINVAL);
        }
        if level == SOL_SOCKET {
            match ctype {
                SCM_RIGHTS => {
                    let nfds = (cmsg_len - 16) / 4;
                    if out.fds.len().saturating_add(nfds) > SCM_MAX_FD {
                        return Err(EINVAL);
                    }
                    for i in 0..nfds {
                        let fpos = off + 16 + i * 4;
                        let fd = i32::from_ne_bytes(ctrl[fpos..fpos + 4].try_into().unwrap());
                        if fd < 0 {
                            return Err(EBADF);
                        }
                        let Some(passed) = fd::with_table(task, |t| {
                            let (ops, description, status_flags) =
                                t.export_description(fd as u32)?;
                            Some(crate::socket::ScmRightsFile {
                                ops,
                                status_flags,
                                description: Some(description),
                            })
                        })
                        .flatten() else {
                            return Err(EBADF);
                        };
                        out.fds.push(passed);
                    }
                }
                SCM_CREDENTIALS => {
                    // Linux requires exactly CMSG_LEN(sizeof(struct ucred)).
                    if cmsg_len != 28 {
                        return Err(EINVAL);
                    }
                    let supplied = crate::socket::Ucred {
                        pid: u32::from_ne_bytes(ctrl[off + 16..off + 20].try_into().unwrap()),
                        uid: u32::from_ne_bytes(ctrl[off + 20..off + 24].try_into().unwrap()),
                        gid: u32::from_ne_bytes(ctrl[off + 24..off + 28].try_into().unwrap()),
                    };
                    out.cred = Some(validate_scm_ucred(supplied)?);
                }
                SCM_TXTIME => {
                    if cmsg_len != 24 {
                        return Err(EINVAL);
                    }
                    out.txtime = Some(u64::from_ne_bytes(
                        ctrl[off + 16..off + 24].try_into().unwrap(),
                    ));
                }
                // `__sock_cmsg_send`: `cmsg_len == CMSG_LEN(sizeof(u32))`,
                // only `SOF_TIMESTAMPING_TX_RECORD_MASK` bits.
                t if t as u32 == narf_net::sock_tstamp::SO_TIMESTAMPING_OLD
                    || t as u32 == narf_net::sock_tstamp::SO_TIMESTAMPING_NEW =>
                {
                    let flags =
                        narf_net::sock_tstamp::parse_cmsg_timestamping(&ctrl[off + 16..end])
                            .map_err(|_| EINVAL)?;
                    out.tsflags = Some(flags);
                }
                t if t as u32 == narf_net::sock_tstamp::SCM_TS_OPT_ID => {
                    if cmsg_len != 16 + 4 {
                        return Err(EINVAL);
                    }
                    out.ts_opt_id = Some(u32::from_ne_bytes(
                        ctrl[off + 16..off + 20].try_into().unwrap(),
                    ));
                }
                SO_PRIORITY => {
                    // `__sock_cmsg_send`: exactly `CMSG_LEN(sizeof(u32))`,
                    // and `sk_set_prio_allowed` (TC_PRIO_BESTEFFORT ..=
                    // TC_PRIO_INTERACTIVE, or CAP_NET_RAW / CAP_NET_ADMIN).
                    if cmsg_len != 20 {
                        return Err(EINVAL);
                    }
                    let prio = u32::from_ne_bytes(ctrl[off + 16..off + 20].try_into().unwrap());
                    if prio > 6
                        && !crate::handlers::capable(CAP_NET_RAW)
                        && !crate::handlers::capable(CAP_NET_ADMIN)
                    {
                        return Err(EPERM);
                    }
                    out.priority = Some(prio);
                }
                SO_MARK => {
                    // `__sock_cmsg_send`: CAP_NET_RAW or CAP_NET_ADMIN before the
                    // length, `CMSG_LEN(sizeof(u32))`.
                    if !crate::handlers::capable(CAP_NET_RAW)
                        && !crate::handlers::capable(CAP_NET_ADMIN)
                    {
                        return Err(EPERM);
                    }
                    if cmsg_len != 20 {
                        return Err(EINVAL);
                    }
                    let mark = u32::from_ne_bytes(ctrl[off + 16..off + 20].try_into().unwrap());
                    out.ip.mark = Some(mark);
                }
                _ => return Err(EINVAL),
            }
        } else if level == SOL_UDP {
            // `udp_cmsg_send` → `__udp_cmsg_send`: UDP_SEGMENT must be exactly
            // CMSG_LEN(sizeof(__u16)); any other SOL_UDP type is -EINVAL. The
            // walk stops at the first error.
            if !matches!(out.udp_gso, Some(Err(_))) {
                out.udp_gso = Some(
                    if ctype as u32 == narf_net::udp_gso::UDP_SEGMENT && cmsg_len == 16 + 2 {
                        Ok(u16::from_ne_bytes([ctrl[off + 16], ctrl[off + 17]]))
                    } else {
                        Err(EINVAL)
                    },
                );
            }
        } else if level == narf_net::ktls::SOL_TLS as i32 {
            // `tls_process_cmsg`: TLS_SET_RECORD_TYPE needs CMSG_LEN(1);
            // any other SOL_TLS type is -EINVAL.
            if !matches!(out.tls, Some(Err(_))) {
                out.tls = Some(
                    if ctype == narf_net::ktls::TLS_SET_RECORD_TYPE && cmsg_len > 16 {
                        Ok(ctrl[off + 16])
                    } else {
                        Err(EINVAL)
                    },
                );
            }
        } else {
            out.ip.push(level, ctype, &ctrl[off + 16..end]);
        }
        // Advance to the next cmsg (CMSG_ALIGN to 8 bytes).
        off += (cmsg_len + 7) & !7;
    }
    Ok(out)
}

/// Install the netlink receive control messages the socket requested.
/// Netlink datagrams carry their authenticated sender credential only when
/// `SO_PASSCRED` is enabled: kernel-originated records use the translated
/// kernel identity, while user-originated records use their queued send-time
/// identity. `NETLINK_PKTINFO` independently carries the numeric multicast
/// group. Keeping those options independent is load-bearing for sd-netlink,
/// which allocates room for only `nl_pktinfo` when it did not request
/// credentials.
fn install_netlink_ancillary(
    msg_ptr: u64,
    cred: Option<crate::socket::Ucred>,
    pktinfo_group: Option<u32>,
    listen_all_nsid: Option<(i32, i32)>,
) -> bool {
    const SOL_SOCKET: i32 = 1;
    const SCM_CREDENTIALS: i32 = 2;
    const SOL_NETLINK: i32 = 270;
    const NETLINK_PKTINFO: i32 = 3;
    let mut records = alloc::vec::Vec::new();
    // Linux netlink_recvmsg emits protocol-specific NETLINK_PKTINFO before
    // the common SCM credential record. The order determines which record a
    // short control buffer preserves.
    if let Some(group) = pktinfo_group {
        records.push((SOL_NETLINK, NETLINK_PKTINFO, group.to_ne_bytes().to_vec()));
    }
    if let Some((kind, nsid)) = listen_all_nsid {
        records.push((SOL_NETLINK, kind, nsid.to_ne_bytes().to_vec()));
    }
    if let Some(cred) = cred {
        let mut data = alloc::vec::Vec::with_capacity(12);
        data.extend_from_slice(&cred.pid.to_ne_bytes());
        data.extend_from_slice(&cred.uid.to_ne_bytes());
        data.extend_from_slice(&cred.gid.to_ne_bytes());
        records.push((SOL_SOCKET, SCM_CREDENTIALS, data));
    }
    put_cmsgs(msg_ptr, &records)
}

/// `udp_cmsg_recv`: on a `UDP_GRO` socket, a datagram delivered as a
/// coalesced GSO skb (`SKB_GSO_UDP_L4`) carries `SOL_UDP` / `UDP_GRO` with
/// its segment size as an `int`. `udp_recvmsg` / `udpv6_recvmsg` emit it
/// after the socket-level records and before the IP-level ones.
fn push_udp_gro_cmsg(
    records: &mut alloc::vec::Vec<(i32, i32, alloc::vec::Vec<u8>)>,
    gro_enabled: bool,
    gso_size: u16,
) {
    const SOL_UDP: i32 = 17;
    if gro_enabled && gso_size != 0 {
        records.push((
            SOL_UDP,
            narf_net::udp_gso::UDP_GRO as i32,
            i32::from(gso_size).to_ne_bytes().to_vec(),
        ));
    }
}

/// IPv6 receive control messages: `sock_recv_cmsgs` (the
/// `SO_TIMESTAMP*` / `SCM_TIMESTAMPING*` records of `__sock_recv_timestamp`),
/// then `UDP_GRO`, then the IPv6-level ones. `udpv6_recvmsg` calls
/// `sock_recv_cmsgs` first.
fn install_ipv6_ancillary(
    msg_ptr: u64,
    sock: &crate::socket::SocketFile,
    ancillary: Option<crate::socket::Inet6RecvAncillary>,
) -> bool {
    let asked = sock.inet6_cmsg_options();
    let mut records = alloc::vec::Vec::new();
    if let Some(ancillary) = ancillary {
        records.extend(sock.recv_tstamp_cmsgs(
            ancillary.tstamp_ns,
            ancillary.hwtstamp_ns,
            ancillary.ifindex,
            ancillary.pkt_len,
        ));
        records.extend(sock.recv_drops_cmsg(ancillary.dropcount));
        push_udp_gro_cmsg(&mut records, sock.udp_gro_enabled(), ancillary.gso_size);
        crate::socket::push_ip6_cmsgs(&mut records, &ancillary, asked);
        // What came over IPv4 has the records of IPv4 next (`ip_cmsg_recv_offset`).
        if let Some(rx) = ancillary.inet4 {
            push_ip_cmsgs(&mut records, &rx, sock.inet4_cmsg_options());
        }
    }
    put_cmsgs(msg_ptr, &records)
}

/// Write `records` (`(level, type, data)`) into the caller's `msg_control`
/// the way Linux's `put_cmsg` (net/core/scm.c) does, one after another: no
/// control buffer, or less room than a `cmsghdr`, sets MSG_CTRUNC and writes
/// nothing; a record that does not fit is cut to the room left (its
/// `cmsg_len` says so) with MSG_CTRUNC; each record then consumes
/// `min(CMSG_SPACE(len), room)`. `msg_controllen` becomes the bytes consumed
/// (`____sys_recvmsg`). Returns whether MSG_CTRUNC applies.
fn put_cmsgs(msg_ptr: u64, records: &[(i32, i32, alloc::vec::Vec<u8>)]) -> bool {
    const CMSG_HDR: usize = 16;
    let ctrl_ptr = read_user_u64(msg_ptr + 32);
    let mut room = read_user_u64(msg_ptr + 40) as usize;
    let mut ctrl = alloc::vec::Vec::new();
    let mut truncated = false;
    for (level, kind, data) in records {
        if ctrl_ptr == 0 || room < CMSG_HDR {
            truncated = true;
            continue;
        }
        let mut cmlen = CMSG_HDR + data.len();
        if room < cmlen {
            truncated = true;
            cmlen = room;
        }
        let start = ctrl.len();
        ctrl.extend_from_slice(&(cmlen as u64).to_ne_bytes());
        ctrl.extend_from_slice(&level.to_ne_bytes());
        ctrl.extend_from_slice(&kind.to_ne_bytes());
        ctrl.extend_from_slice(&data[..cmlen - CMSG_HDR]);
        let consumed = (CMSG_HDR + data.len()).next_multiple_of(8).min(room);
        ctrl.resize(start + consumed, 0);
        room -= consumed;
    }
    if ctrl_ptr != 0 && !ctrl.is_empty() {
        // SAFETY: copy_to_user validates the user control-buffer range.
        let _ = unsafe { copy_to_user(ctrl_ptr, &ctrl) };
    }
    // SAFETY: copy_to_user validates the msghdr field before writing it.
    let _ = unsafe { copy_to_user(msg_ptr + 40, &(ctrl.len() as u64).to_ne_bytes()) };
    truncated
}

/// IPv4 receive control messages, `ip_cmsg_recv_offset`
/// (net/ipv4/ip_sockglue.c), in its order: IP_PKTINFO (struct in_pktinfo),
/// IP_TTL (int), IP_TOS (one byte), IP_RECVOPTS and IP_RETOPTS (the options of
/// the packet and those of an answer, for a packet that has some),
/// IP_ORIGDSTADDR (sockaddr_in). Linux writes PASSSEC only with an LSM peer label
/// and IP_CHECKSUM only for CHECKSUM_COMPLETE; none of those arise here, so — as
/// on Linux for such a packet — they produce nothing. IP_RECVFRAGSIZE (int) is
/// last, for a reassembled packet.
fn install_ipv4_ancillary(
    msg_ptr: u64,
    sock: &crate::socket::SocketFile,
    rx: Option<crate::socket::Inet4RxInfo>,
    opts: crate::socket::Inet4CmsgOptions,
    udp_gro: bool,
) -> bool {
    let mut records = alloc::vec::Vec::new();
    let mut unanswerable = false;
    if let Some(rx) = rx {
        // `sock_recv_cmsgs` → `__sock_recv_timestamp`.
        records.extend(sock.recv_tstamp_cmsgs(
            rx.tstamp_ns,
            rx.hwtstamp_ns,
            rx.ifindex,
            rx.pkt_len,
        ));
        records.extend(sock.recv_drops_cmsg(rx.dropcount));
        push_udp_gro_cmsg(&mut records, udp_gro, rx.gso_size);
        push_ip_cmsgs(&mut records, &rx, opts);
        // `ip_cmsg_recv_retopts`: MSG_CTRUNC for options that no answer can have.
        unanswerable = opts.retopts && rx.options.to_answer(opts.net_ns_id).is_none();
    }
    put_cmsgs(msg_ptr, &records) || unanswerable
}

/// `ip_cmsg_recv_offset`'s records for `rx` the socket asked for, in its
/// order: IP_PKTINFO, IP_TTL, IP_TOS, IP_RECVOPTS, IP_RETOPTS, IP_ORIGDSTADDR,
/// IP_RECVFRAGSIZE.
fn push_ip_cmsgs(
    records: &mut alloc::vec::Vec<(i32, i32, alloc::vec::Vec<u8>)>,
    rx: &crate::socket::Inet4RxInfo,
    opts: crate::socket::Inet4CmsgOptions,
) {
    const SOL_IP: i32 = 0;
    const IP_TOS: i32 = 1;
    const IP_TTL: i32 = 2;
    const IP_RECVOPTS: i32 = 6;
    const IP_RETOPTS: i32 = 7;
    const IP_PKTINFO: i32 = 8;
    const IP_ORIGDSTADDR: i32 = 20;
    const IP_RECVFRAGSIZE: i32 = 25;
    {
        if opts.pktinfo {
            let mut info = alloc::vec::Vec::with_capacity(12);
            info.extend_from_slice(&(rx.ifindex as i32).to_ne_bytes());
            info.extend_from_slice(&rx.spec_dst.to_be_bytes());
            info.extend_from_slice(&rx.dst.to_be_bytes());
            records.push((SOL_IP, IP_PKTINFO, info));
        }
        if opts.recvttl {
            records.push((SOL_IP, IP_TTL, i32::from(rx.ttl).to_ne_bytes().to_vec()));
        }
        if opts.recvtos {
            records.push((SOL_IP, IP_TOS, alloc::vec![rx.tos]));
        }
        if !rx.options.raw().is_empty() {
            if opts.recvopts {
                records.push((SOL_IP, IP_RECVOPTS, rx.options.raw().to_vec()));
            }
            let answer = opts.retopts.then(|| rx.options.to_answer(opts.net_ns_id));
            if let Some(answer) = answer.flatten() {
                records.push((SOL_IP, IP_RETOPTS, answer));
            }
        }
        if opts.origdstaddr {
            let mut sin = alloc::vec![0u8; 16];
            sin[0..2].copy_from_slice(&2u16.to_ne_bytes());
            sin[2..4].copy_from_slice(&rx.dport.to_be_bytes());
            sin[4..8].copy_from_slice(&rx.dst.to_be_bytes());
            records.push((SOL_IP, IP_ORIGDSTADDR, sin));
        }
        if opts.fragsize && rx.frag_max != 0 {
            let size = (rx.frag_max as i32).to_ne_bytes().to_vec();
            records.push((SOL_IP, IP_RECVFRAGSIZE, size));
        }
    }
}

/// Install the control records produced by `packet_recvmsg`: generic receive
/// timestamp first (`sock_recv_cmsgs` → `__sock_recv_timestamp`), then
/// `PACKET_AUXDATA` (`put_cmsg`); for an error-queue read
/// (`sock_recv_errqueue`) the timestamps, then `PACKET_TX_TIMESTAMP` with
/// the report's `sock_extended_err`. Returns whether any requested record
/// was truncated.
fn install_packet_ancillary(
    msg_ptr: u64,
    sock: &crate::socket::SocketFile,
    ancillary: Option<crate::socket::packet::PacketRecvAncillary>,
) -> bool {
    const SOL_PACKET: i32 = 263;
    const PACKET_AUXDATA: i32 = 8;
    const PACKET_TX_TIMESTAMP: i32 = 16;

    let mut records = alloc::vec::Vec::new();
    if let Some(ancillary) = ancillary {
        records.extend(narf_net::sock_tstamp::sock_recv_timestamp(
            sock.rcv_ts_mode(),
            sock.sock_tstamp().tsflags(),
            &narf_net::sock_tstamp::RxSkbTstamp {
                tstamp_ns: ancillary.tstamp_ns,
                hwtstamp_ns: ancillary.hardware_ns,
                err_queue: ancillary.errqueue.is_some(),
                opt_stats: ancillary.opt_stats,
                pktinfo: Some((ancillary.ifindex, ancillary.pkt_len)),
            },
            &[],
        ));
        if let Some(ee) = ancillary.errqueue {
            records.push((SOL_PACKET, PACKET_TX_TIMESTAMP, ee.to_vec()));
        }
        if let Some(auxdata) = ancillary.auxdata {
            records.push((SOL_PACKET, PACKET_AUXDATA, auxdata.to_vec()));
        }
    }
    put_cmsgs(msg_ptr, &records)
}

/// Install AF_UNIX ancillary data in Linux's common-SCM order: credentials
/// first, then descriptor rights. Exact `CMSG_LEN` capacity is sufficient;
/// trailing `CMSG_SPACE` padding is consumed only when the caller supplied it.
fn install_recv_ancillary(
    msg_ptr: u64,
    fds: alloc::vec::Vec<crate::socket::ScmRightsFile>,
    cred: Option<crate::socket::Ucred>,
    cloexec: bool,
) -> bool {
    const SOL_SOCKET: i32 = 1;
    const SCM_RIGHTS: i32 = 1;
    const SCM_CREDENTIALS: i32 = 2;
    let ctrl_ptr = read_user_u64(msg_ptr + 32);
    let ctrl_len = read_user_u64(msg_ptr + 40) as usize;
    if fds.is_empty() && cred.is_none() {
        // No ancillary data — report an empty control buffer.
        // SAFETY: writing 8 bytes to the `msg_controllen` field at `msg_ptr + 40`;
        // `copy_to_user` range-validates the user address and SMAP-brackets the
        // write, so a bad pointer returns Err rather than faulting the kernel.
        let _ = unsafe { copy_to_user(msg_ptr + 40, &0u64.to_le_bytes()) };
        return false;
    }
    let control_capacity = if ctrl_ptr == 0 { 0 } else { ctrl_len };
    // Bound scratch space by the records we can actually emit, not by the
    // caller's arbitrary control capacity. Common credentials/rights fit on
    // the stack. Encode installed fd numbers in this buffer so it also serves
    // as the rollback list if the final guarded copy faults.
    let maximum = if cred.is_some() { 32 } else { 0 }
        + if fds.is_empty() {
            0
        } else {
            (16 + fds.len() * 4).next_multiple_of(8)
        };
    let mut ctrl = match MessageBuffer::<64>::try_new(control_capacity.min(maximum)) {
        Ok(buffer) => buffer,
        Err(_) => {
            // No fd was installed. Drop their retained references and report
            // truncation, as when descriptor allocation cannot make progress.
            // SAFETY: the guarded copy validates the msghdr output field.
            let _ = unsafe { copy_to_user(msg_ptr + 40, &0u64.to_le_bytes()) };
            return true;
        }
    };
    let mut used = 0;
    let mut truncated = false;
    let push_cmsg = |ctrl: &mut [u8], used: &mut usize, ctype: i32, data: &[u8]| -> bool {
        let room = ctrl.len() - *used;
        if room < 16 {
            return false;
        }
        let full_len = 16 + data.len();
        let cmsg_len = core::cmp::min(full_len, room);
        let start = *used;
        ctrl[start..start + 8].copy_from_slice(&(cmsg_len as u64).to_le_bytes());
        ctrl[start + 8..start + 12].copy_from_slice(&SOL_SOCKET.to_le_bytes());
        ctrl[start + 12..start + 16].copy_from_slice(&ctype.to_le_bytes());
        ctrl[start + 16..start + cmsg_len].copy_from_slice(&data[..cmsg_len - 16]);
        let consumed = core::cmp::min((full_len + 7) & !7, room);
        *used += consumed;
        cmsg_len == full_len
    };

    // `__scm_recv_common`: SCM_CREDENTIALS precedes SCM_RIGHTS. This order is
    // observable when the control buffer is short.
    if let Some(c) = cred {
        let mut data = [0u8; 12];
        data[0..4].copy_from_slice(&c.pid.to_le_bytes());
        data[4..8].copy_from_slice(&c.uid.to_le_bytes());
        data[8..12].copy_from_slice(&c.gid.to_le_bytes());
        if !push_cmsg(&mut ctrl, &mut used, SCM_CREDENTIALS, &data) {
            truncated = true;
        }
    }

    // Install only descriptors whose integer values can be reported. Linux's
    // `scm_max_fds` needs `CMSG_LEN`, not full aligned `CMSG_SPACE`, so a
    // 20-byte buffer can carry exactly one descriptor.
    let rights_start = used;
    let rights_room = ctrl.len() - used;
    let max_rights = rights_room.saturating_sub(16) / 4;
    let rights_to_install = core::cmp::min(fds.len(), max_rights);
    truncated |= rights_to_install < fds.len();
    let task = current_task_id();
    let mut installed = 0;
    for passed in fds.into_iter().take(rights_to_install) {
        // `scm_detach_fds` → `receive_fd` installs the sender's `struct
        // file` itself. The open file description carries what the file
        // names, so `/proc/<pid>/fd/<n>` of the new descriptor reads the
        // sender's path with nothing to copy here — sshd's monitor passes
        // the pty it allocated to the session process this way, and
        // `ttyname` of the session's stdin reads that link.
        if let Some(newfd) = fd::with_table_alloc(task, |t| {
            t.open_transferred(
                passed.ops.clone(),
                passed.description.clone(),
                passed.status_flags,
                if cloexec { crate::fd::FD_CLOEXEC } else { 0 },
            )
        })
        .flatten()
        {
            let offset = rights_start + 16 + installed * 4;
            ctrl[offset..offset + 4].copy_from_slice(&newfd.to_le_bytes());
            installed += 1;
        } else {
            truncated = true;
            break;
        }
    }
    if installed != 0 {
        let cmsg_len = 16 + installed * 4;
        ctrl[rights_start..rights_start + 8].copy_from_slice(&(cmsg_len as u64).to_le_bytes());
        ctrl[rights_start + 8..rights_start + 12].copy_from_slice(&SOL_SOCKET.to_le_bytes());
        ctrl[rights_start + 12..rights_start + 16].copy_from_slice(&SCM_RIGHTS.to_le_bytes());
        used += cmsg_len.next_multiple_of(8).min(rights_room);
    }
    if ctrl_ptr == 0 {
        // SAFETY: 8-byte write to `msg_controllen` at `msg_ptr + 40`.
        let _ = unsafe { copy_to_user(msg_ptr + 40, &0u64.to_le_bytes()) };
        return true;
    }
    // Do not leave installed but unreachable fds behind if the user control
    // range was bad or raced with an unmap. Linux's `receive_fd` publishes the
    // integer before `fd_install`; NARF installs first, so it must roll back.
    // SAFETY: `ctrl_ptr` is the caller's msg_control address; copy_to_user
    // validates the complete emitted range and SMAP-brackets the write.
    let copied = used == 0 || unsafe { copy_to_user(ctrl_ptr, &ctrl[..used]) }.is_ok();
    if !copied {
        for i in 0..installed {
            let offset = rights_start + 16 + i * 4;
            let newfd = u32::from_le_bytes(ctrl[offset..offset + 4].try_into().unwrap());
            let _ = fd::with_table(task, |table| table.close(newfd));
        }
        used = 0;
        truncated = true;
    }
    // SAFETY: 8-byte write to `msg_controllen` at `msg_ptr + 40`.
    let _ = unsafe { copy_to_user(msg_ptr + 40, &(used as u64).to_le_bytes()) };
    truncated
}

#[inline]
fn read_user_u32(ptr: u64) -> u32 {
    let mut b = [0u8; 4];
    // SAFETY: caller guarantees ptr is a valid user address; SMAP bracket
    // guards the access.
    // SAFETY: Valid memory or trusted environment
    let _ = unsafe { copy_from_user(&mut b, ptr) };
    u32::from_ne_bytes(b)
}

#[inline]
fn read_user_u64(ptr: u64) -> u64 {
    let mut b = [0u8; 8];
    // SAFETY: same contract as read_user_u32.
    let _ = unsafe { copy_from_user(&mut b, ptr) };
    u64::from_ne_bytes(b)
}

/// Write a u32 to a user address (helper for getsockopt length field, etc.)
#[inline]
fn write_user_u32(ptr: u64, val: u32) {
    let b = val.to_ne_bytes();
    // SAFETY: caller guarantees ptr is a valid user address; SMAP bracket
    // guards the access.
    // SAFETY: Valid memory or trusted environment
    let _ = unsafe { copy_to_user(ptr, &b) };
}

/// Write a u16 to a user address.
#[inline]
#[allow(dead_code)] // TODO(narf): unused — reserved for a not-yet-wired path
fn write_user_u16(ptr: u64, val: u16) {
    let b = val.to_le_bytes();
    // SAFETY: caller guarantees `ptr` is a valid user address; copy_to_user
    // range-validates it and SMAP-brackets the 2-byte write.
    // SAFETY: Valid memory or trusted environment
    let _ = unsafe { copy_to_user(ptr, &b) };
}

// ── Advisory locks: flock(2), fcntl(2) ──────────────────────────

/// How a lock request ended, for the system call that made it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LockEnd {
    Granted,
    Errno(i64),
    /// A signal ended the wait: -ERESTARTSYS.
    Interrupted,
}

/// `locks_lock_file_wait`: take `lock` on `file`, or give up the range for
/// F_UNLCK. A request that `sleeps` waits until nothing is in its way.
pub(crate) fn lock_file_wait(
    ctx: &mut dyn TrapContext,
    task: u64,
    file: crate::fd::locks::FileKey,
    lock: crate::fd::locks::Lock,
    sleeps: bool,
) -> LockEnd {
    use crate::fd::locks::{Refused, Request};
    // For the state dumps.
    let note_wait = |id: usize| {
        if let Some(uctx) = crate::user_task::current_user_task() {
            // SAFETY: the in-flight task's poller-pinned context; an atomic.
            unsafe { (*uctx).flock_key.store(id, Ordering::Relaxed) };
        }
    };
    let request = Request::new(file, lock, task);
    loop {
        match request.set(sleeps) {
            Ok(()) => return LockEnd::Granted,
            Err(Refused::Conflict(_)) => return LockEnd::Errno(EAGAIN),
            Err(Refused::Deadlock) => return LockEnd::Errno(EDEADLK),
            Err(Refused::Blocked) => {}
        }
        note_wait(request.id());
        let arm = |waker: &core::task::Waker| request.arm(waker);
        let end = wait_event_interruptible(ctx, None, || request.woken(), arm);
        note_wait(0);
        match end {
            WaitEnd::Done | WaitEnd::TimedOut => {}
            WaitEnd::Interrupted => return LockEnd::Interrupted,
            WaitEnd::NoStack => return LockEnd::Errno(EAGAIN),
        }
    }
}

/// `/proc/<pid>/task/` contents: the thread ids of `pid`'s group,
/// reported in the READER's pid namespace.
///
/// `pid` arrives as an outer ProcessId (procfs has already resolved the
/// path component). Each member's identity is its Linux TID — a sibling's
/// own `TASK_TO_LINUX_TID` number, the leader's tgid — never its tgid
/// (`task_to_pid_raw` maps EVERY member to the tgid, which listed the leader
/// once per thread and made every sibling's `task/<tid>` ENOENT) and never
/// a scheduler TaskId. Linux `proc_task_readdir` renders
/// `task_pid_nr_ns(task, ns)` and skips a thread invisible in `ns`
/// (fs/proc/base.c); `proc_pid_report` is that filter-and-translate.
pub fn proc_thread_list(pid: u64) -> alloc::vec::Vec<u64> {
    // The reverse index bounds this walk to the requested group. Validate
    // after releasing its lock: reap may remove the Task before its index
    // entry, and exec can move a member to another group.
    thread_group_members(pid)
        .into_iter()
        .filter(|&tid| {
            crate::task::task_get(tid).is_some_and(|task| task.pid.load(Ordering::Relaxed) == pid)
        })
        .filter_map(|task| proc_pid_report(task_to_linux_tid_raw(task).unwrap_or(pid)))
        .filter(|&v| v != 0)
        .collect()
}

/// `/proc/locks` rows for every advisory lock this kernel holds, `fcntl` and
/// `flock` alike, and for the requests that wait for one.
///
/// The pid translation happens HERE rather than in procfs, because it is
/// namespace-relative: `report_pid_to` maps the owner into the READER's
/// pid namespace, exactly as `locks_translate_pid` does. An OFD lock
/// reports -1 — its owner is an open file description, so there is no
/// process to name, and the description can outlive the task that made it.
pub fn proc_locks_rows() -> alloc::vec::Vec<narf_filesystem::procfs::aggregate::LockRow> {
    use crate::fd::locks::{LockKind, F_WRLCK, OFFSET_MAX};
    use narf_filesystem::procfs::aggregate::{LockFlavour, LockRow};
    let reader = current_task_id();
    let mut rows = alloc::vec::Vec::new();
    let mut hidden = false;

    for row in crate::fd::locks::snapshot() {
        let lock = row.lock;
        let (dev, ino) = row.file.numbers();
        let pid = if lock.kind == LockKind::Ofd {
            -1
        } else {
            report_pid_to(reader, lock.pid) as i32
        };
        // `locks_show`: a lock of a process outside the reader's pid namespace
        // is left out, and so are the requests that wait for it. A request is
        // shown all the same.
        if row.depth == 0 {
            hidden = pid == 0;
        }
        if hidden {
            continue;
        }
        rows.push(LockRow {
            number: row.number,
            depth: row.depth,
            flavour: match lock.kind {
                LockKind::Posix => LockFlavour::Posix,
                LockKind::Ofd => LockFlavour::Ofd,
                LockKind::Flock => LockFlavour::Flock,
            },
            exclusive: lock.ty == F_WRLCK,
            pid,
            dev,
            ino,
            start: lock.start as u64,
            // Linux's `fl_end == OFFSET_MAX`, which renders as EOF.
            end: (lock.end != OFFSET_MAX).then_some(lock.end as u64),
        });
    }
    rows
}

// ── Terminal attributes (termios) ───────────────────────────────
//
// Per-task kernel-side termios store. tcgetattr/tcsetattr round
// trip through this so consumers (libreadline, password prompts,
// Rust's Stdin::lock) see the values they wrote. The console
// driver consults the same storage to decide whether to deliver
// ^C as SIGINT (ISIG bit), echo input (ECHO bit), buffer until
// newline (ICANON bit).
//
// The c_lflag bits that matter here:
const ICANON: u32 = 0x0002;
const ECHO_FLAG: u32 = 0x0008;
const ISIG: u32 = 0x0001;

/// Wire-stable termios image. 60 bytes — matches glibc's shape on
/// x86_64 (4*tcflag + 1 line-disc + 32 cc + 2 speed).
#[repr(C)]
#[derive(Copy, Clone, Debug)]
pub struct KTermios {
    pub c_iflag: u32,
    pub c_oflag: u32,
    pub c_cflag: u32,
    pub c_lflag: u32,
    pub c_line: u8,
    pub c_cc: [u8; 32],
    pub _pad: [u8; 3],
    pub c_ispeed: u32,
    pub c_ospeed: u32,
}

impl KTermios {
    pub const fn cooked() -> Self {
        Self {
            c_iflag: 0,
            c_oflag: 0,
            c_cflag: 0x0080, // CREAD
            c_lflag: ICANON | ECHO_FLAG | ISIG,
            c_line: 0,
            c_cc: [0; 32],
            _pad: [0; 3],
            c_ispeed: 0,
            c_ospeed: 0,
        }
    }
}

static TASK_TERMIOS: narf_lib::sync::IrqSafeSpinLock<
    Option<alloc::collections::BTreeMap<u64, KTermios>>,
> = narf_lib::sync::IrqSafeSpinLock::new(None);

pub fn termios_of_task(task: u64) -> KTermios {
    let g = TASK_TERMIOS.lock();
    g.as_ref()
        .and_then(|m| m.get(&task).copied())
        .unwrap_or(KTermios::cooked())
}

pub fn set_termios_of_task(task: u64, t: KTermios) {
    let mut g = TASK_TERMIOS.lock();
    let map = g.get_or_insert_with(alloc::collections::BTreeMap::new);
    map.insert(task, t);
}

/// Most recent task to read from the console. Tracked so the
/// console driver knows which task to deliver SIGINT to when ^C
/// is read. Updated on each console read.
static FOREGROUND_TASK: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

pub fn note_console_reader(task: u64) {
    FOREGROUND_TASK.store(task, Ordering::Release);
}

pub fn foreground_task() -> u64 {
    FOREGROUND_TASK.load(Ordering::Acquire)
}

/// Console line-discipline hook: invoked by `console_tty` when ISIG is
/// set on the console termios and an input byte matches a signal-
/// generating control char. ^C → SIGINT (2), ^\ → SIGQUIT (3),
/// ^Z → SIGTSTP (20). The signal goes to the entire FOREGROUND PROCESS
/// GROUP (proper job control), which is the group of the task currently
/// reading the console. Returns true iff the byte was consumed as a
/// signal (so it is NOT returned through read).
///
/// ISIG gating + c_cc matching already happened in `console_tty`; this
/// only maps the byte to a signal and fans it out to the pgrp. The
/// trap-return signal-delivery hook takes it on each member's next
/// return to user mode.
pub fn maybe_deliver_signal_for_input(byte: u8) -> bool {
    let signum = match byte {
        0x03 => 2,  // SIGINT  (^C)
        0x1C => 3,  // SIGQUIT (^\)
        0x1A => 20, // SIGTSTP (^Z)
        _ => return false,
    };
    let task = foreground_task();
    if task == 0 {
        return false;
    }
    let pgrp = read_pgid(task);
    if deliver_signal_to_pgrp(pgrp, signum) {
        return true;
    }
    // Fallback: no pgrp members resolved — deliver to the reader's process.
    let _ = raise_group_signal(task, signum, GroupSigInfo::Kernel);
    true
}

// ── I/O multiplexing — poll / epoll / eventfd / timerfd / signalfd ──

// Wave-61: pidfd_open(pid, flags) → fd that signals POLLIN on exit.
// Linux x86_64 number 434. flags is currently ignored — PIDFD_NONBLOCK
// (0x0800) is the only documented bit and our pidfd reads return
// immediately anyway.

// Wave-64: `timerfd_gettime(fd, &curr_value)` — snapshot the
// currently-armed timer. Writes `itimerspec` (16 B interval +
// 16 B value-remaining; absolute time stripped because the read
// view is the relative gap from `now` to the next fire). Returns
// 0 on success or -1 on a bad fd / NULL out ptr.
//
// Linux ref: `fs/timerfd.c`:SYSCALL_DEFINE2(timerfd_gettime, …)
// (GPL-2.0-or-later, kernel.org).

static TIMERFD_ARCS: ArcShardTable<crate::io_mux::TimerFd> =
    [const { ArcShard::new() }; ARC_SHARDS];

fn timerfd_arc_register(arc: &alloc::sync::Arc<crate::io_mux::TimerFd>) {
    arc_shard_register(&TIMERFD_ARCS, arc);
}

/// Recover the concrete `TimerFd` behind a descriptor, distinguishing Linux's two rejection reasons.
/// `do_timerfd_gettime`/`do_timerfd_settime` (fs/timerfd.c) both open with
///
/// ```text
/// CLASS(fd, f)(ufd);
/// if (fd_empty(f))                             return -EBADF;
/// if (fd_file(f)->f_op != &timerfd_fops)       return -EINVAL;
/// ```
///
/// so "no such descriptor" and "that descriptor is not a timerfd" are
/// different errnos. Collapsing both into one `None` (and then into a bare
/// -1 → EPERM) hid a plain programming error behind a permissions failure.
/// Returns `Err(EBADF)` / `Err(EINVAL)` as positive errno codes.
pub(crate) fn timerfd_arc_from_fd_checked(
    task: u64,
    fd: u32,
) -> Result<alloc::sync::Arc<crate::io_mux::TimerFd>, i64> {
    let arc_ops = fd::with_table(task, |t| t.get(fd).map(|e| e.ops.clone()))
        .flatten()
        .ok_or(EBADF)?;
    let raw = alloc::sync::Arc::as_ptr(&arc_ops) as *const () as usize;
    arc_shard_get(&TIMERFD_ARCS, raw).ok_or(EINVAL)
}

// ── Wave-70 SignalFdFile side table ────────────────────────────────
// Same shape as the EpollFile / SocketFile / TimerFd Arc maps: a raw-
// pointer-keyed Arc map lets us recover the concrete type from the
// `dyn FileOps` we stored in the fd table.
static SIGNALFD_ARCS: ArcShardTable<crate::linux_compat::SignalFdFile> =
    [const { ArcShard::new() }; ARC_SHARDS];

fn signalfd_arc_register(arc: &alloc::sync::Arc<crate::linux_compat::SignalFdFile>) {
    arc_shard_register(&SIGNALFD_ARCS, arc);
}

pub(crate) fn signalfd_arc_from_fd(
    task: u64,
    fd: u32,
) -> Option<alloc::sync::Arc<crate::linux_compat::SignalFdFile>> {
    let arc_ops = fd::with_table(task, |t| t.get(fd).map(|e| e.ops.clone())).flatten()?;
    let raw = alloc::sync::Arc::as_ptr(&arc_ops) as *const () as usize;
    arc_shard_get(&SIGNALFD_ARCS, raw)
}

// ── Installer ──────────────────────────────────────────────────────

/// Bridge fn boot installs into `narf_abi::install_file_op_bridge`.
/// Routes ring-submitted file ops through the same `SyscallTable`
/// the int-0x80 / svc gate uses. The `cx` cancel context is the
/// per-inflight token the dispatcher hands us — we check it before
/// dispatching the (synchronous) syscall body so a parallel
/// `OpCode::Cancel` lands cleanly.
#[cfg(feature = "native-ring")]
pub fn abi_file_op_bridge(
    subject: Option<narf_abi::DispatchContext<'_>>,
    kind: narf_abi::FileOpKind,
    args: &narf_abi::FileOpArgs,
    cx: &narf_abi::CancelCtx<'_>,
) -> narf_abi::FileOpReturn {
    // The legacy syscall body below is only valid on the owner's own
    // continuation. Never impersonate a different submitting task by running
    // its fd/MM operations against this worker's ambient current state.
    let owner_matches = subject.is_some_and(|subject| {
        crate::user_task::with_current_task_owner(|owner| {
            core::ptr::eq(owner.authority.as_ref(), subject.authority)
                && subject.authority.domain_for_image(subject.image).is_ok()
        })
        .unwrap_or(false)
    });
    #[cfg(feature = "kernel-test")]
    let owner_matches = owner_matches || subject.is_none();
    if !owner_matches {
        return narf_abi::FileOpReturn {
            status: narf_abi::NarfStatus::Unsupported as u32,
            value: 0,
        };
    }
    if cx.is_cancel_requested() {
        // Signal Cancelled to the dispatcher (status=2 mirrors
        // NarfStatus::Cancelled). The dispatcher converts to
        // Cancelled / CancelRequested based on CANCELLABLE.
        return narf_abi::FileOpReturn {
            status: 2,
            value: 0,
        };
    }
    // The stable v1 ring operation is base-only and predates Linux-range
    // munmap support. Preserve that ABI here instead of teaching raw syscall
    // 11 to accept `len == 0` (Linux requires EINVAL for that call).
    if kind == narf_abi::FileOpKind::Munmap {
        let status = current_address_space()
            .ok_or(())
            .and_then(|as_ref| handler_sys_munmap::munmap_native_v1(&as_ref, args.a0))
            .map(|()| 0)
            .unwrap_or(1);
        return narf_abi::FileOpReturn { status, value: 0 };
    }
    let num: u32 = match kind {
        narf_abi::FileOpKind::Open => Syscall::OpenFile.raw(),
        narf_abi::FileOpKind::Read => Syscall::Read.raw(),
        narf_abi::FileOpKind::Write => Syscall::Write.raw(),
        narf_abi::FileOpKind::Close => Syscall::Close.raw(),
        narf_abi::FileOpKind::Mmap => Syscall::Mmap.raw(),
        // Returned by the native-v1 compatibility arm above.
        narf_abi::FileOpKind::Munmap => unreachable!(),
    };
    let sargs = crate::SyscallArgs {
        arg0: args.a0,
        arg1: args.a1,
        arg2: args.a2,
        arg3: args.a3,
        arg4: args.a4,
        arg5: args.a5,
    };
    // Plain entry only fires plain handlers; our file ops are
    // raw. Build a synthetic `TrapContext` whose
    // `redirect_to_kernel` returns false (so handlers that would
    // unwind fall back to `set_return`), then route through
    // `kernel_syscall_entry`.
    struct BridgeCtx {
        args: crate::SyscallArgs,
        ret: crate::SyscallReturn,
    }
    impl crate::TrapContext for BridgeCtx {
        fn args(&self) -> &crate::SyscallArgs {
            &self.args
        }
        fn set_return(&mut self, r: crate::SyscallReturn) {
            self.ret = r;
        }
        fn user_rsp(&self) -> u64 {
            0
        }
        fn rip(&self) -> u64 {
            0
        }
        fn set_rip(&mut self, _rip: u64) {}
        fn redirect_to_kernel(&mut self, _r: u64, _s: u64) -> bool {
            false
        }
    }
    let mut ctx = BridgeCtx {
        args: sargs,
        ret: crate::SyscallReturn::invalid_op(),
    };
    crate::kernel_syscall_entry(num, &mut ctx);
    narf_abi::FileOpReturn {
        status: ctx.ret.status as u32,
        value: ctx.ret.value,
    }
}

// ── Dispatcher spawn helper ────────────────────────────────────────
//
// After Bootstrap mints the ring pair, the kernel-side ends sit in
// the per-task table waiting for somebody to drive them. The boot
// path (or a test fixture) calls `spawn_dispatcher_for(task_id)` to
// transfer ownership of the kernel ends to a freshly-spawned async
// task running `Dispatcher::run`. Returns the dispatcher's
// scheduler `TaskId`, or `None` if Bootstrap hasn't run for `task_id`
// (or its kernel ends were already taken).

/// Spawn an `abi::Dispatcher` task to drive the ring pair Bootstrap
/// minted for `task_id`. Returns the scheduler TaskId of the new
/// dispatcher task, or `None` if there's nothing to drive.
///
/// The dispatcher is bound to `task_id` (`Dispatcher::for_task`,
/// #1363 wiring): every cap a submission presents resolves against
/// that task's own table, so the task cannot spend another task's
/// capabilities through its rings.
#[cfg(feature = "native-ring")]
pub fn spawn_dispatcher_for(task_id: u64) -> Option<narf_scheduler::TaskId> {
    let (session, ends) = {
        let mut table = BOOTSTRAP_TABLE.lock();
        let entry = table.as_mut()?.get_mut(&task_id)?;
        (entry.session.clone(), entry.kernel.take()?)
    };
    Some(narf_scheduler::spawn(async move {
        let mut d = narf_abi::Dispatcher::for_authority(
            ends.sq_drain,
            ends.cq_prod,
            session.authority.clone(),
            Some(session.closed.clone()),
        );
        d.run().await;
    }))
}

// ── Loadable kernel modules ─────────────────────────────────────────
//
// `init_module(2)` and `finit_module(2)` take an in-memory image of
// a relocatable ELF and link it into the running kernel via the
// `narf-modules` crate. `delete_module(2)` removes a loaded module
// by name. All three accept user pointers; we copy the image into
// kernel space before parsing so the user can't race the parser.

/// Map a module-loader outcome to a Linux return value. A foreign
/// image (a real Linux `.ko`, or anything lacking NARF's module
/// contract) becomes a success no-op: NARF is monolithic, so the
/// drivers `modprobe`/`systemd-modules-load` ask for are already
/// built in or genuinely absent — Linux answers builtin loads with
/// `EEXIST`, which modprobe treats as success. Returning 0 lets those
/// oneshot units complete instead of failing (and blocking dependents
/// past the systemd job timeout). Genuine NARF-module failures and
/// argument errors keep their real errno.
fn init_module_result(
    r: Result<
        narf_lib::tcb_arena::TcbArc<narf_modules::Module>,
        narf_modules::syscalls::ModuleSyscallError,
    >,
) -> u64 {
    match r {
        Ok(_) => 0,
        Err(e) if e.is_foreign_image() => 0,
        Err(e) => (e.to_errno() as i64) as u64,
    }
}

/// Drop the core set of handlers into `table`. Idempotent — later
/// subsystems can install richer handlers over the same slots
/// (e.g. a real file-descriptor-backed `Read`).
pub fn install_core_syscalls(table: &mut SyscallTable) {
    #[cfg(feature = "native-ring")]
    table.install_raw(Syscall::Bootstrap, "bootstrap", RawFnHandler(sys_bootstrap));
    table.install_raw(Syscall::Write, "write", RawFnHandler(sys_write));
    table.install_raw(Syscall::Writev, "writev", RawFnHandler(sys_writev));
    table.install_raw(Syscall::Read, "read", RawFnHandler(sys_read));
    table.install_raw(Syscall::Close, "close", RawFnHandler(sys_close));
    table.install_raw(Syscall::Mmap, "mmap", RawFnHandler(sys_mmap));
    table.install_raw(Syscall::Munmap, "munmap", RawFnHandler(sys_munmap));
    table.install_raw(Syscall::Mremap, "mremap", RawFnHandler(sys_mremap));
    table.install_raw(Syscall::Sendfile, "sendfile", RawFnHandler(sys_sendfile));
    table.install_raw(Syscall::MProtect, "mprotect", RawFnHandler(sys_mprotect));
    table.install_raw(Syscall::MLock, "mlock", RawFnHandler(sys_mlock));
    table.install_raw(Syscall::MUnlock, "munlock", RawFnHandler(sys_munlock));
    table.install_raw(Syscall::Madvise, "madvise", RawFnHandler(sys_madvise));
    // Batch 18: AS-wide locking, secret memory, NUMA placement.
    table.install_raw(Syscall::Mlockall, "mlockall", RawFnHandler(sys_mlockall));
    table.install_raw(
        Syscall::Munlockall,
        "munlockall",
        RawFnHandler(sys_munlockall),
    );
    table.install_raw(
        Syscall::MemfdSecret,
        "memfd_secret",
        RawFnHandler(sys_memfd_secret),
    );
    table.install_raw(
        Syscall::ProcessMadvise,
        "process_madvise",
        RawFnHandler(sys_process_madvise),
    );
    table.install_raw(
        Syscall::MovePages,
        "move_pages",
        RawFnHandler(sys_move_pages),
    );
    table.install_raw(
        Syscall::SetMempolicyHomeNode,
        "set_mempolicy_home_node",
        RawFnHandler(sys_set_mempolicy_home_node),
    );
    table.install_raw(
        Syscall::MigratePages,
        "migrate_pages",
        RawFnHandler(sys_migrate_pages),
    );
    table.install_raw(Syscall::Execve, "execve", RawFnHandler(sys_execve));
    // Batch 19: process & scheduling.
    table.install_raw(Syscall::Vfork, "vfork", RawFnHandler(sys_vfork));
    table.install_raw(Syscall::Execveat, "execveat", RawFnHandler(sys_execveat));
    table.install_raw(Syscall::Rseq, "rseq", RawFnHandler(sys_rseq));
    table.install_raw(
        Syscall::Faccessat2,
        "faccessat2",
        RawFnHandler(sys_faccessat2),
    );
    table.install_raw(
        Syscall::Fchmodat2,
        "fchmodat2",
        RawFnHandler(sys_at2_reshape),
    );
    table.install_raw(
        Syscall::FutexWaitv,
        "futex_waitv",
        RawFnHandler(sys_futex_waitv),
    );
    table.install_raw(
        Syscall::FutexWake,
        "futex_wake",
        RawFnHandler(sys_futex_wake),
    );
    table.install_raw(
        Syscall::FutexWait,
        "futex_wait",
        RawFnHandler(sys_futex_wait),
    );
    table.install_raw(
        Syscall::FutexRequeue,
        "futex_requeue",
        RawFnHandler(sys_futex_requeue),
    );
    table.install_raw(Syscall::Wait4, "wait4", RawFnHandler(sys_wait4));
    table.install_raw(Syscall::Waitid, "waitid", RawFnHandler(sys_waitid));
    mount_types::register_mount_types();
    table.install_raw(Syscall::Mount, "mount", RawFnHandler(sys_mount));
    table.install_raw(Syscall::Umount2, "umount2", RawFnHandler(sys_umount2));
    table.install_raw(Syscall::Quotactl, "quotactl", RawFnHandler(sys_quotactl));
    // x86_64 only: the variants have no aarch64 wire number.
    table.install_raw(Syscall::Swapon, "swapon", RawFnHandler(sys_swapon));
    table.install_raw(Syscall::Swapoff, "swapoff", RawFnHandler(sys_swapoff));
    table.install_raw(Syscall::Statfs, "statfs", RawFnHandler(sys_statfs));
    table.install_raw(Syscall::Fstatfs, "fstatfs", RawFnHandler(sys_fstatfs));
    table.install_raw(Syscall::Unshare, "unshare", RawFnHandler(sys_unshare));
    table.install_raw(Syscall::Setns, "setns", RawFnHandler(sys_setns));
    table.install_raw(Syscall::Chroot, "chroot", RawFnHandler(sys_chroot));
    table.install_raw(Syscall::Fchroot, "fchroot", RawFnHandler(sys_fchroot));
    table.install_raw(
        Syscall::PivotRoot,
        "pivot_root",
        RawFnHandler(sys_pivot_root),
    );
    table.install_raw(Syscall::Sigreturn, "sigreturn", RawFnHandler(sys_sigreturn));
    table.install_raw(Syscall::SocketOpen, "socket", RawFnHandler(sys_socket));
    table.install_raw(Syscall::SocketBind, "bind", RawFnHandler(sys_socket_bind));
    table.install_raw(
        Syscall::SocketListen,
        "listen",
        RawFnHandler(sys_socket_listen),
    );
    table.install_raw(
        Syscall::SocketAccept,
        "accept",
        RawFnHandler(sys_socket_accept),
    );
    table.install_raw(
        Syscall::SocketAccept4,
        "accept4",
        RawFnHandler(sys_socket_accept4),
    );
    table.install_raw(
        Syscall::SocketPair,
        "socketpair",
        RawFnHandler(sys_socketpair),
    );
    table.install_raw(
        Syscall::SocketConnect,
        "connect",
        RawFnHandler(sys_socket_connect),
    );
    table.install_raw(Syscall::SocketSend, "send", RawFnHandler(sys_socket_send));
    table.install_raw(Syscall::SocketRecv, "recv", RawFnHandler(sys_socket_recv));
    table.install_raw(
        Syscall::SocketShutdown,
        "shutdown",
        RawFnHandler(sys_socket_shutdown),
    );
    table.install_raw(
        Syscall::SocketGetSockOpt,
        "getsockopt",
        RawFnHandler(sys_socket_getsockopt),
    );
    table.install_raw(
        Syscall::SocketSetSockOpt,
        "setsockopt",
        RawFnHandler(sys_socket_setsockopt),
    );
    table.install_raw(
        Syscall::SocketGetSockName,
        "getsockname",
        RawFnHandler(sys_socket_getsockname),
    );
    table.install_raw(
        Syscall::SocketGetPeerName,
        "getpeername",
        RawFnHandler(sys_socket_getpeername),
    );
    table.install_raw(
        Syscall::SocketSendMsg,
        "sendmsg",
        RawFnHandler(sys_socket_sendmsg),
    );
    table.install_raw(
        Syscall::SocketRecvMsg,
        "recvmsg",
        RawFnHandler(sys_socket_recvmsg),
    );
    table.install_raw(
        Syscall::SockRegisterBuf,
        "sock_register_buf",
        RawFnHandler(sys_sock_register_buf),
    );
    table.install_raw(
        Syscall::SockSendZc,
        "sock_send_zc",
        RawFnHandler(sys_sock_send_zc),
    );
    table.install_raw(Syscall::Eventfd, "eventfd2", RawFnHandler(sys_eventfd2));
    table.install_raw(Syscall::Bpf, "bpf", RawFnHandler(sys_bpf));
    table.install_raw(
        Syscall::PidfdOpen,
        "pidfd_open",
        RawFnHandler(sys_pidfd_open),
    );
    table.install_raw(
        Syscall::TimerfdCreate,
        "timerfd_create",
        RawFnHandler(sys_timerfd_create),
    );
    table.install_raw(
        Syscall::TimerfdSettime,
        "timerfd_settime",
        RawFnHandler(sys_timerfd_settime),
    );
    table.install_raw(
        Syscall::TimerfdGettime,
        "timerfd_gettime",
        RawFnHandler(sys_timerfd_gettime),
    );
    table.install_raw(Syscall::Signalfd, "signalfd4", RawFnHandler(sys_signalfd));
    #[cfg(target_arch = "x86_64")]
    table.install_raw(
        Syscall::SignalfdLegacy,
        "signalfd",
        RawFnHandler(handler_sys_signalfd::sys_signalfd_legacy),
    );
    table.install_raw(Syscall::Tcgetattr, "tcgetattr", RawFnHandler(sys_tcgetattr));
    table.install_raw(Syscall::Tcsetattr, "tcsetattr", RawFnHandler(sys_tcsetattr));
    table.install_raw(Syscall::Flock, "flock", RawFnHandler(sys_flock));
    table.install_raw(
        Syscall::FbConnect,
        "fb_connect",
        RawFnHandler(sys_fb_connect),
    );
    table.install_raw(Syscall::FbInfo, "fb_info", RawFnHandler(sys_fb_info));
    table.install_raw(
        Syscall::FbRingMap,
        "fb_ring_map",
        RawFnHandler(sys_fb_ring_map),
    );
    table.install_raw(
        Syscall::FbFlushWait,
        "fb_flush_wait",
        RawFnHandler(sys_fb_flush_wait),
    );
    table.install_raw(
        Syscall::FbDisconnect,
        "fb_disconnect",
        RawFnHandler(sys_fb_disconnect),
    );
    table.install_raw(
        Syscall::ShmemCreate,
        "shmem_create",
        RawFnHandler(sys_shmem_create),
    );
    table.install_raw(Syscall::ShmemMap, "shmem_map", RawFnHandler(sys_shmem_map));
    table.install_raw(
        Syscall::ShmemDestroy,
        "shmem_destroy",
        RawFnHandler(sys_shmem_destroy),
    );
    table.install_raw(
        Syscall::FirmwareInstall,
        "firmware_install",
        RawFnHandler(sys_firmware_install),
    );
    #[cfg(feature = "native-ring")]
    table.install_raw(Syscall::RingKick, "ringkick", RawFnHandler(sys_ring_kick));
    table.install_raw(Syscall::GetPid, "getpid", RawFnHandler(sys_getpid));
    table.install_raw(Syscall::GetPpid, "getppid", RawFnHandler(sys_getppid));
    table.install_raw(Syscall::Gettid, "gettid", RawFnHandler(sys_gettid));
    table.install_raw(Syscall::Clone, "clone", RawFnHandler(sys_clone));
    table.install_raw(Syscall::Fork, "fork", RawFnHandler(sys_fork));
    {
        table.install_raw(Syscall::Clone3, "clone3", RawFnHandler(sys_clone3));
        table.install_raw(
            Syscall::SetTidAddress,
            "set_tid_address",
            RawFnHandler(sys_set_tid_address),
        );
    }
    #[cfg(target_arch = "x86_64")]
    {
        table.install_raw(
            Syscall::ArchPrctl,
            "arch_prctl",
            RawFnHandler(sys_arch_prctl),
        );
    }
    table.install_raw(Syscall::GetUid, "getuid", RawFnHandler(sys_getuid));
    table.install_raw(Syscall::GetGid, "getgid", RawFnHandler(sys_getgid));
    table.install_raw(Syscall::SetUid, "setuid", RawFnHandler(sys_setuid));
    table.install_raw(Syscall::SetGid, "setgid", RawFnHandler(sys_setgid));
    table.install_raw(Syscall::Getresuid, "getresuid", RawFnHandler(sys_getresuid));
    table.install_raw(Syscall::Setresuid, "setresuid", RawFnHandler(sys_setresuid));
    table.install_raw(Syscall::Getresgid, "getresgid", RawFnHandler(sys_getresgid));
    table.install_raw(Syscall::Setresgid, "setresgid", RawFnHandler(sys_setresgid));
    table.install_raw(Syscall::Getgroups, "getgroups", RawFnHandler(sys_getgroups));
    table.install_raw(Syscall::Setgroups, "setgroups", RawFnHandler(sys_setgroups));
    table.install_raw(Syscall::Getpgid, "getpgid", RawFnHandler(sys_getpgid));
    table.install_raw(Syscall::Setpgid, "setpgid", RawFnHandler(sys_setpgid));
    table.install_raw(Syscall::Getsid, "getsid", RawFnHandler(sys_getsid));
    table.install_raw(Syscall::Setsid, "setsid", RawFnHandler(sys_setsid));
    table.install_raw(Syscall::Vhangup, "vhangup", RawFnHandler(sys_vhangup));
    table.install_raw(
        Syscall::GetHostname,
        "gethostname",
        RawFnHandler(sys_gethostname),
    );
    table.install_raw(
        Syscall::SetHostname,
        "sethostname",
        RawFnHandler(sys_sethostname),
    );
    // POSIX uname(2) — always present. Reads the UTS struct only;
    // doesn't depend on per-task UTS-namespace infrastructure.
    table.install_raw(Syscall::Uname, "uname", RawFnHandler(sys_uname));
    table.install_raw(
        Syscall::Setdomainname,
        "setdomainname",
        RawFnHandler(sys_setdomainname),
    );
    #[cfg(feature = "container")]
    {
        // The self-contained sysvipc module supersedes the id-by-key
        // semget/msgget in any linux-compat build; only register the
        // container-namespace versions when linux-compat is absent.
    }
    table.install_raw(Syscall::Getrlimit, "getrlimit", RawFnHandler(sys_getrlimit));
    table.install_raw(Syscall::Setrlimit, "setrlimit", RawFnHandler(sys_setrlimit));
    table.install_raw(Syscall::Prlimit64, "prlimit64", RawFnHandler(sys_prlimit64));
    table.install_raw(Syscall::Umask, "umask", RawFnHandler(sys_umask));
    table.install_raw(Syscall::Getcpu, "getcpu", RawFnHandler(sys_getcpu));
    table.install_raw(
        Syscall::SchedGetaffinity,
        "sched_getaffinity",
        RawFnHandler(sys_sched_getaffinity),
    );
    table.install_raw(
        Syscall::SchedSetaffinity,
        "sched_setaffinity",
        RawFnHandler(sys_sched_setaffinity),
    );
    table.install_raw(
        Syscall::SchedGetPriorityMax,
        "sched_get_priority_max",
        RawFnHandler(sys_sched_get_priority_max),
    );
    table.install_raw(
        Syscall::SchedGetPriorityMin,
        "sched_get_priority_min",
        RawFnHandler(sys_sched_get_priority_min),
    );
    table.install_raw(
        Syscall::SchedGetparam,
        "sched_getparam",
        RawFnHandler(sys_sched_getparam),
    );
    table.install_raw(
        Syscall::SchedSetparam,
        "sched_setparam",
        RawFnHandler(sys_sched_setparam),
    );
    table.install_raw(Syscall::Prctl, "prctl", RawFnHandler(sys_prctl));
    table.install_raw(Syscall::Seccomp, "seccomp", RawFnHandler(sys_seccomp));
    table.install_raw(
        Syscall::Getpriority,
        "getpriority",
        RawFnHandler(sys_getpriority),
    );
    table.install_raw(
        Syscall::Setpriority,
        "setpriority",
        RawFnHandler(sys_setpriority),
    );
    table.install_raw(Syscall::Times, "times", RawFnHandler(sys_times));
    table.install_raw(Syscall::Getrusage, "getrusage", RawFnHandler(sys_getrusage));
    table.install_raw(Syscall::ExitTask, "exit", RawFnHandler(sys_exit_task));
    table.install_raw(
        Syscall::ExitGroup,
        "exit_group",
        RawFnHandler(sys_exit_group),
    );
    table.install_raw(Syscall::Yield, "yield", RawFnHandler(sys_yield));
    table.install_raw(Syscall::Sleep, "sleep", RawFnHandler(sys_sleep));
    table.install_raw(Syscall::Brk, "brk", RawFnHandler(sys_brk));
    table.install_raw(
        Syscall::ClockGetTime,
        "clock_gettime",
        RawFnHandler(sys_clock_gettime),
    );
    table.install_raw(
        Syscall::ClockSetTime,
        "clock_settime",
        RawFnHandler(sys_clock_settime),
    );
    {
        table.install_raw(
            Syscall::Gettimeofday,
            "gettimeofday",
            RawFnHandler(sys_gettimeofday),
        );
        table.install_raw(
            Syscall::Settimeofday,
            "settimeofday",
            RawFnHandler(sys_settimeofday),
        );
        table.install_raw(Syscall::Time, "time", RawFnHandler(sys_time));
        table.install_raw(
            Syscall::IoprioSet,
            "ioprio_set",
            RawFnHandler(sys_ioprio_set),
        );
        table.install_raw(
            Syscall::IoprioGet,
            "ioprio_get",
            RawFnHandler(sys_ioprio_get),
        );
    }
    {
        // Wave-73: POSIX per-process timers + clock_nanosleep.
        table.install_raw(
            Syscall::TimerCreate,
            "timer_create",
            RawFnHandler(crate::posix_timer::sys_timer_create),
        );
        table.install_raw(
            Syscall::TimerSettime,
            "timer_settime",
            RawFnHandler(crate::posix_timer::sys_timer_settime),
        );
        table.install_raw(
            Syscall::TimerGettime,
            "timer_gettime",
            RawFnHandler(crate::posix_timer::sys_timer_gettime),
        );
        table.install_raw(
            Syscall::TimerGetoverrun,
            "timer_getoverrun",
            RawFnHandler(crate::posix_timer::sys_timer_getoverrun),
        );
        table.install_raw(
            Syscall::TimerDelete,
            "timer_delete",
            RawFnHandler(crate::posix_timer::sys_timer_delete),
        );
        table.install_raw(
            Syscall::ClockNanosleep,
            "clock_nanosleep",
            RawFnHandler(crate::posix_timer::sys_clock_nanosleep),
        );
        table.install_raw(
            Syscall::Nanosleep,
            "nanosleep",
            RawFnHandler(crate::posix_timer::sys_nanosleep),
        );
        // Batch 7: BSD interval timers (ITIMER_REAL → SIGALRM) + alarm.
        table.install_raw(
            Syscall::Setitimer,
            "setitimer",
            RawFnHandler(crate::posix_timer::sys_setitimer),
        );
        table.install_raw(
            Syscall::Getitimer,
            "getitimer",
            RawFnHandler(crate::posix_timer::sys_getitimer),
        );
        table.install_raw(
            Syscall::Alarm,
            "alarm",
            RawFnHandler(crate::posix_timer::sys_alarm),
        );
        // Batch 8: POSIX message queues + inotify.
        table.install_raw(
            Syscall::MqOpen,
            "mq_open",
            RawFnHandler(crate::mqueue::sys_mq_open),
        );
        table.install_raw(
            Syscall::MqUnlink,
            "mq_unlink",
            RawFnHandler(crate::mqueue::sys_mq_unlink),
        );
        table.install_raw(
            Syscall::MqTimedsend,
            "mq_timedsend",
            RawFnHandler(crate::mqueue::sys_mq_timedsend),
        );
        table.install_raw(
            Syscall::MqTimedreceive,
            "mq_timedreceive",
            RawFnHandler(crate::mqueue::sys_mq_timedreceive),
        );
        table.install_raw(
            Syscall::MqNotify,
            "mq_notify",
            RawFnHandler(crate::mqueue::sys_mq_notify),
        );
        table.install_raw(
            Syscall::MqGetsetattr,
            "mq_getsetattr",
            RawFnHandler(crate::mqueue::sys_mq_getsetattr),
        );
        table.install_raw(
            Syscall::InotifyInit1,
            "inotify_init1",
            RawFnHandler(crate::fsnotify::inotify::sys_inotify_init1),
        );
        table.install_raw(
            Syscall::InotifyInit,
            "inotify_init",
            RawFnHandler(crate::fsnotify::inotify::sys_inotify_init_no_flags),
        );
        table.install_raw(
            Syscall::InotifyAddWatch,
            "inotify_add_watch",
            RawFnHandler(crate::fsnotify::inotify::sys_inotify_add_watch),
        );
        table.install_raw(
            Syscall::InotifyRmWatch,
            "inotify_rm_watch",
            RawFnHandler(crate::fsnotify::inotify::sys_inotify_rm_watch),
        );
        // Batch 23: fanotify — events delivered through the same fs_notify
        // dispatch as inotify, each carrying an open fd to the object.
        table.install_raw(
            Syscall::FanotifyInit,
            "fanotify_init",
            RawFnHandler(crate::fsnotify::fanotify::syscalls::sys_fanotify_init),
        );
        table.install_raw(
            Syscall::FanotifyMark,
            "fanotify_mark",
            RawFnHandler(crate::fsnotify::fanotify::syscalls::sys_fanotify_mark),
        );
        // Batch 24: Landlock — path-based access control, enforced at open.
        table.install_raw(
            Syscall::LandlockCreateRuleset,
            "landlock_create_ruleset",
            RawFnHandler(crate::landlock::sys_landlock_create_ruleset),
        );
        table.install_raw(
            Syscall::LandlockAddRule,
            "landlock_add_rule",
            RawFnHandler(crate::landlock::sys_landlock_add_rule),
        );
        table.install_raw(
            Syscall::LandlockRestrictSelf,
            "landlock_restrict_self",
            RawFnHandler(crate::landlock::sys_landlock_restrict_self),
        );
        // Batch 25: generic LSM self-attribute syscalls.
        table.install_raw(
            Syscall::LsmGetSelfAttr,
            "lsm_get_self_attr",
            RawFnHandler(crate::lsm::sys_lsm_get_self_attr),
        );
        table.install_raw(
            Syscall::LsmSetSelfAttr,
            "lsm_set_self_attr",
            RawFnHandler(crate::lsm::sys_lsm_set_self_attr),
        );
        table.install_raw(
            Syscall::LsmListModules,
            "lsm_list_modules",
            RawFnHandler(crate::lsm::sys_lsm_list_modules),
        );
        // New mount API round 1: file handles.
        table.install_raw(
            Syscall::NameToHandleAt,
            "name_to_handle_at",
            RawFnHandler(sys_name_to_handle_at),
        );
        table.install_raw(
            Syscall::OpenByHandleAt,
            "open_by_handle_at",
            RawFnHandler(sys_open_by_handle_at),
        );
        // New mount API round 2: fsopen/fsconfig/fsmount/move_mount/...
        table.install_raw(
            Syscall::Fsopen,
            "fsopen",
            RawFnHandler(crate::mount_api::sys_fsopen),
        );
        table.install_raw(
            Syscall::Fsconfig,
            "fsconfig",
            RawFnHandler(crate::mount_api::sys_fsconfig),
        );
        table.install_raw(
            Syscall::Fsmount,
            "fsmount",
            RawFnHandler(crate::mount_api::sys_fsmount),
        );
        table.install_raw(
            Syscall::MoveMount,
            "move_mount",
            RawFnHandler(crate::mount_api::sys_move_mount),
        );
        table.install_raw(
            Syscall::OpenTree,
            "open_tree",
            RawFnHandler(crate::mount_api::sys_open_tree),
        );
        table.install_raw(
            Syscall::OpenTreeAttr,
            "open_tree_attr",
            RawFnHandler(crate::mount_api::sys_open_tree_attr),
        );
        table.install_raw(
            Syscall::Fspick,
            "fspick",
            RawFnHandler(crate::mount_api::sys_fspick),
        );
        table.install_raw(
            Syscall::MountSetattr,
            "mount_setattr",
            RawFnHandler(crate::mount_api::sys_mount_setattr),
        );
        // Batch 21: keyrings — a real in-kernel key store.
        table.install_raw(
            Syscall::AddKey,
            "add_key",
            RawFnHandler(crate::keyring::sys_add_key),
        );
        table.install_raw(
            Syscall::RequestKey,
            "request_key",
            RawFnHandler(crate::keyring::sys_request_key),
        );
        table.install_raw(
            Syscall::Keyctl,
            "keyctl",
            RawFnHandler(crate::keyring::sys_keyctl),
        );
        // Batch 11: System V semaphores + message queues. These override
        // the container-only id-by-key `semget`/`msgget` (registered
        // earlier) with self-contained backing that works without the
        // container feature.
        table.install_raw(
            Syscall::Semget,
            "semget",
            RawFnHandler(crate::sysvipc::sys_semget),
        );
        table.install_raw(
            Syscall::Semop,
            "semop",
            RawFnHandler(crate::sysvipc::sys_semop),
        );
        table.install_raw(
            Syscall::Semctl,
            "semctl",
            RawFnHandler(crate::sysvipc::sys_semctl),
        );
        table.install_raw(
            Syscall::Semtimedop,
            "semtimedop",
            RawFnHandler(crate::sysvipc::sys_semtimedop),
        );
        table.install_raw(
            Syscall::Msgget,
            "msgget",
            RawFnHandler(crate::sysvipc::sys_msgget),
        );
        table.install_raw(
            Syscall::Msgsnd,
            "msgsnd",
            RawFnHandler(crate::sysvipc::sys_msgsnd),
        );
        table.install_raw(
            Syscall::Msgrcv,
            "msgrcv",
            RawFnHandler(crate::sysvipc::sys_msgrcv),
        );
        table.install_raw(
            Syscall::Msgctl,
            "msgctl",
            RawFnHandler(crate::sysvipc::sys_msgctl),
        );
        // Batch 12: System V shared memory with real frame backing. The
        // linux-compat shmget supersedes the container id-by-key version.
        table.install_raw(Syscall::Shmget, "shmget", RawFnHandler(sys_shmget_compat));
        table.install_raw(Syscall::Shmat, "shmat", RawFnHandler(sys_shmat));
        table.install_raw(Syscall::Shmdt, "shmdt", RawFnHandler(sys_shmdt));
        table.install_raw(Syscall::Shmctl, "shmctl", RawFnHandler(sys_shmctl));
    }
    table.install_raw(Syscall::Sigaction, "sigaction", RawFnHandler(sys_sigaction));
    table.install_raw(
        Syscall::RtSigaction,
        "rt_sigaction",
        RawFnHandler(sys_rt_sigaction),
    );
    table.install_raw(Syscall::Kill, "kill", RawFnHandler(sys_kill));
    table.install_raw(Syscall::Pause, "pause", RawFnHandler(sys_pause));
    table.install_raw(Syscall::Tgkill, "tgkill", RawFnHandler(sys_tgkill));
    table.install_raw(Syscall::Tkill, "tkill", RawFnHandler(sys_tkill));
    // Batch 16: signal queueing with siginfo (delivered via the pending
    // bitmask; the siginfo payload isn't preserved yet).
    table.install_raw(
        Syscall::RtSigqueueinfo,
        "rt_sigqueueinfo",
        RawFnHandler(sys_rt_sigqueueinfo),
    );
    table.install_raw(
        Syscall::RtTgsigqueueinfo,
        "rt_tgsigqueueinfo",
        RawFnHandler(sys_rt_tgsigqueueinfo),
    );
    table.install_raw(Syscall::Ptrace, "ptrace", RawFnHandler(sys_ptrace));
    table.install_raw(Syscall::Futex, "futex", RawFnHandler(sys_futex));
    table.install_raw(
        Syscall::Sigprocmask,
        "sigprocmask",
        RawFnHandler(sys_sigprocmask),
    );
    table.install_raw(
        Syscall::Sigaltstack,
        "sigaltstack",
        RawFnHandler(sys_sigaltstack),
    );
    table.install_raw(
        Syscall::RtSigpending,
        "rt_sigpending",
        RawFnHandler(sys_rt_sigpending),
    );
    table.install_raw(
        Syscall::RtSigsuspend,
        "rt_sigsuspend",
        RawFnHandler(sys_rt_sigsuspend),
    );
    table.install_raw(
        Syscall::RtSigtimedwait,
        "rt_sigtimedwait",
        RawFnHandler(sys_rt_sigtimedwait),
    );
    // restart_syscall — kernel-injected continuation. NARF has no
    // restart_block, so (like Linux's do_no_restart_syscall) it returns
    // -EINTR. See sys_restart_syscall's comment for the restart model.
    table.install_raw(
        Syscall::RestartSyscall,
        "restart_syscall",
        RawFnHandler(sys_restart_syscall),
    );

    // Tier-2 fd-table breadth + path-resolution + pipe(2).
    table.install_raw(Syscall::Dup, "dup", RawFnHandler(sys_dup));
    table.install_raw(Syscall::Dup2, "dup2", RawFnHandler(sys_dup2));
    table.install_raw(Syscall::Dup3, "dup3", RawFnHandler(sys_dup3));
    table.install_raw(Syscall::Fcntl, "fcntl", RawFnHandler(sys_fcntl));
    table.install_raw(Syscall::Ioctl, "ioctl", RawFnHandler(sys_ioctl));
    {
        table.install_raw(Syscall::Stat, "stat", RawFnHandler(sys_stat_linux));
        table.install_raw(Syscall::Lstat, "lstat", RawFnHandler(sys_lstat_linux));
        table.install_raw(Syscall::Fstat, "fstat", RawFnHandler(sys_fstat_linux));
        table.install_raw(Syscall::OpenFile, "open", RawFnHandler(sys_open_linux));
    }
    table.install_raw(Syscall::Pipe, "pipe", RawFnHandler(sys_pipe));
    table.install_raw(Syscall::Ftruncate, "ftruncate", RawFnHandler(sys_ftruncate));
    table.install_raw(Syscall::Truncate, "truncate", RawFnHandler(sys_truncate));
    table.install_raw(Syscall::Pread64, "pread64", RawFnHandler(sys_pread64));
    table.install_raw(Syscall::Pwrite64, "pwrite64", RawFnHandler(sys_pwrite64));
    table.install_raw(Syscall::Fsync, "fsync", RawFnHandler(sys_fsync));
    table.install_raw(Syscall::Fdatasync, "fdatasync", RawFnHandler(sys_fdatasync));
    table.install_raw(Syscall::Pipe2, "pipe2", RawFnHandler(sys_pipe2));
    table.install_raw(Syscall::Fallocate, "fallocate", RawFnHandler(sys_fallocate));
    table.install_raw(
        Syscall::CopyFileRange,
        "copy_file_range",
        RawFnHandler(sys_copy_file_range),
    );
    table.install_raw(
        Syscall::MemfdCreate,
        "memfd_create",
        RawFnHandler(sys_memfd_create),
    );
    table.install_raw(Syscall::Fchmod, "fchmod", RawFnHandler(sys_fchmod));
    table.install_raw(Syscall::Fchown, "fchown", RawFnHandler(sys_fchown));
    table.install_raw(Syscall::Fchmodat, "fchmodat", RawFnHandler(sys_fchmodat));
    table.install_raw(
        Syscall::Fchownat,
        "fchownat",
        RawFnHandler(sys_fchmodat_or_fchownat),
    );
    table.install_raw(Syscall::Faccessat, "faccessat", RawFnHandler(sys_faccessat));
    table.install_raw(Syscall::Openat, "openat", RawFnHandler(sys_openat));
    table.install_raw(
        Syscall::Newfstatat,
        "newfstatat",
        RawFnHandler(sys_newfstatat_linux),
    );
    table.install_raw(Syscall::Statx, "statx", RawFnHandler(sys_statx));
    table.install_raw(Syscall::Unlinkat, "unlinkat", RawFnHandler(sys_unlinkat));
    table.install_raw(Syscall::Mkdirat, "mkdirat", RawFnHandler(sys_mkdirat));
    table.install_raw(Syscall::Mknodat, "mknodat", RawFnHandler(sys_mknodat));
    table.install_raw(Syscall::Mknod, "mknod", RawFnHandler(sys_mknod));
    table.install_raw(Syscall::Renameat, "renameat", RawFnHandler(sys_renameat));
    table.install_raw(Syscall::Symlinkat, "symlinkat", RawFnHandler(sys_symlinkat));
    table.install_raw(
        Syscall::Readlinkat,
        "readlinkat",
        RawFnHandler(sys_readlinkat),
    );
    table.install_raw(Syscall::Access, "access", RawFnHandler(sys_access));
    table.install_raw(Syscall::Chmod, "chmod", RawFnHandler(sys_chmod));
    table.install_raw(Syscall::Chown, "chown", RawFnHandler(sys_chown));

    // Tier-2 cwd state + nanosleep wired into the table. Sleep
    // already replaced the noop_ok stub above.
    table.install_raw(Syscall::Chdir, "chdir", RawFnHandler(sys_chdir));
    table.install_raw(Syscall::Getcwd, "getcwd", RawFnHandler(sys_getcwd));
    table.install_raw(Syscall::Lseek, "lseek", RawFnHandler(sys_lseek));
    table.install_raw(Syscall::Unlink, "unlink", RawFnHandler(sys_unlink));
    table.install_raw(Syscall::Mkdir, "mkdir", RawFnHandler(sys_mkdir));
    table.install_raw(Syscall::Rmdir, "rmdir", RawFnHandler(sys_rmdir));
    table.install_raw(Syscall::Rename, "rename", RawFnHandler(sys_rename));
    table.install_raw(Syscall::Link, "link", RawFnHandler(sys_link));
    table.install_raw(Syscall::Linkat, "linkat", RawFnHandler(sys_linkat));
    table.install_raw(Syscall::Fchdir, "fchdir", RawFnHandler(sys_fchdir));
    table.install_raw(Syscall::Readlink, "readlink", RawFnHandler(sys_readlink));
    table.install_raw(Syscall::Symlink, "symlink", RawFnHandler(sys_symlink));
    table.install_raw(Syscall::Listdir, "listdir", RawFnHandler(sys_listdir));
    table.install_raw(
        Syscall::Getdents64,
        "getdents64",
        RawFnHandler(sys_getdents64),
    );
    // Legacy 32-bit-offset getdents (x86_64 78; no aarch64 wire number).
    table.install_raw(Syscall::Getdents, "getdents", RawFnHandler(sys_getdents));

    // Tier-3z entropy.
    table.install_raw(Syscall::GetRandom, "getrandom", RawFnHandler(sys_getrandom));

    // I/O multiplexing: poll / select / pselect6 / epoll.
    table.install_raw(Syscall::Poll, "poll", RawFnHandler(crate::poll::sys_poll));
    table.install_raw(
        Syscall::Ppoll,
        "ppoll",
        RawFnHandler(crate::poll::sys_ppoll),
    );
    table.install_raw(Syscall::Sysinfo, "sysinfo", RawFnHandler(sys_sysinfo));
    table.install_raw(Syscall::Splice, "splice", RawFnHandler(sys_splice));
    table.install_raw(
        Syscall::Membarrier,
        "membarrier",
        RawFnHandler(sys_membarrier),
    );
    table.install_raw(
        Syscall::ClockGetres,
        "clock_getres",
        RawFnHandler(sys_clock_getres),
    );
    table.install_raw(
        Syscall::CloseRange,
        "close_range",
        RawFnHandler(sys_close_range),
    );
    table.install_raw(
        Syscall::SchedGetScheduler,
        "sched_getscheduler",
        RawFnHandler(sys_sched_getscheduler),
    );
    table.install_raw(
        Syscall::SchedSetScheduler,
        "sched_setscheduler",
        RawFnHandler(sys_sched_setscheduler),
    );
    table.install_raw(
        Syscall::SchedRrGetInterval,
        "sched_rr_get_interval",
        RawFnHandler(sys_sched_rr_get_interval),
    );
    table.install_raw(Syscall::Msync, "msync", RawFnHandler(sys_msync));
    table.install_raw(Syscall::Mincore, "mincore", RawFnHandler(sys_mincore));
    table.install_raw(Syscall::Sync, "sync", RawFnHandler(sys_sync));
    table.install_raw(Syscall::Syncfs, "syncfs", RawFnHandler(sys_syncfs));
    table.install_raw(
        Syscall::Personality,
        "personality",
        RawFnHandler(sys_personality),
    );
    table.install_raw(Syscall::Fadvise64, "fadvise64", RawFnHandler(sys_fadvise64));
    table.install_raw(Syscall::Mlock2, "mlock2", RawFnHandler(sys_mlock2));
    table.install_raw(
        Syscall::SetRobustList,
        "set_robust_list",
        RawFnHandler(sys_set_robust_list),
    );
    table.install_raw(
        Syscall::GetRobustList,
        "get_robust_list",
        RawFnHandler(sys_get_robust_list),
    );
    table.install_raw(Syscall::Renameat2, "renameat2", RawFnHandler(sys_renameat2));
    table.install_raw(
        Syscall::PidfdSendSignal,
        "pidfd_send_signal",
        RawFnHandler(sys_pidfd_send_signal),
    );
    table.install_raw(
        Syscall::Sendmmsg,
        "sendmmsg",
        RawFnHandler(sys_socket_sendmmsg),
    );
    table.install_raw(
        Syscall::Recvmmsg,
        "recvmmsg",
        RawFnHandler(sys_socket_recvmmsg),
    );
    table.install_raw(Syscall::Openat2, "openat2", RawFnHandler(sys_openat2));
    table.install_raw(Syscall::Preadv, "preadv", RawFnHandler(sys_preadv));
    table.install_raw(Syscall::Pwritev, "pwritev", RawFnHandler(sys_pwritev));
    // Batch 7: capabilities, extended attributes, file-range hints.
    table.install_raw(Syscall::Capget, "capget", RawFnHandler(sys_capget));
    table.install_raw(Syscall::Capset, "capset", RawFnHandler(sys_capset));
    table.install_raw(Syscall::Setxattr, "setxattr", RawFnHandler(sys_setxattr));
    table.install_raw(Syscall::Getxattr, "getxattr", RawFnHandler(sys_getxattr));
    table.install_raw(Syscall::Listxattr, "listxattr", RawFnHandler(sys_listxattr));
    // Batch 13: xattr l*/f*/remove variants. NARF has no symlink-follow
    // distinction, so the l* variants alias the path handlers.
    table.install_raw(Syscall::Lsetxattr, "lsetxattr", RawFnHandler(sys_lsetxattr));
    table.install_raw(Syscall::Lgetxattr, "lgetxattr", RawFnHandler(sys_lgetxattr));
    table.install_raw(
        Syscall::Llistxattr,
        "llistxattr",
        RawFnHandler(sys_llistxattr),
    );
    table.install_raw(
        Syscall::Removexattr,
        "removexattr",
        RawFnHandler(sys_removexattr),
    );
    table.install_raw(
        Syscall::Lremovexattr,
        "lremovexattr",
        RawFnHandler(sys_lremovexattr),
    );
    table.install_raw(Syscall::Fsetxattr, "fsetxattr", RawFnHandler(sys_fsetxattr));
    table.install_raw(Syscall::Fgetxattr, "fgetxattr", RawFnHandler(sys_fgetxattr));
    table.install_raw(
        Syscall::Flistxattr,
        "flistxattr",
        RawFnHandler(sys_flistxattr),
    );
    table.install_raw(
        Syscall::Fremovexattr,
        "fremovexattr",
        RawFnHandler(sys_fremovexattr),
    );
    table.install_raw(
        Syscall::QuotactlFd,
        "quotactl_fd",
        RawFnHandler(sys_quotactl_fd),
    );
    table.install_raw(Syscall::Cachestat, "cachestat", RawFnHandler(sys_cachestat));
    table.install_raw(Syscall::Mseal, "mseal", RawFnHandler(sys_mseal));
    #[cfg(feature = "container")]
    table.install_raw(
        Syscall::Listns,
        "listns",
        RawFnHandler(handler_sys_listns::sys_listns),
    );
    table.install_raw(
        Syscall::Syslog,
        "syslog",
        RawFnHandler(handler_sys_syslog::sys_syslog),
    );
    table.install_raw(
        Syscall::ProcessMrelease,
        "process_mrelease",
        RawFnHandler(handler_sys_process_mrelease::sys_process_mrelease),
    );
    table.install_raw(
        Syscall::FileGetattr,
        "file_getattr",
        RawFnHandler(sys_file_getattr),
    );
    table.install_raw(
        Syscall::FileSetattr,
        "file_setattr",
        RawFnHandler(sys_file_setattr),
    );
    // Mount-table queries (Linux 6.8).
    table.install_raw(Syscall::Statmount, "statmount", RawFnHandler(sys_statmount));
    table.install_raw(Syscall::Listmount, "listmount", RawFnHandler(sys_listmount));
    // The general form the twelve above are presets of (Linux 6.13).
    table.install_raw(
        Syscall::Setxattrat,
        "setxattrat",
        RawFnHandler(sys_setxattrat),
    );
    table.install_raw(
        Syscall::Getxattrat,
        "getxattrat",
        RawFnHandler(sys_getxattrat),
    );
    table.install_raw(
        Syscall::Listxattrat,
        "listxattrat",
        RawFnHandler(sys_listxattrat),
    );
    table.install_raw(
        Syscall::Removexattrat,
        "removexattrat",
        RawFnHandler(sys_removexattrat),
    );
    // Batch 14: filesystem misc (legacy x86_64-only entries).
    table.install_raw(Syscall::Creat, "creat", RawFnHandler(sys_creat));
    table.install_raw(Syscall::Lchown, "lchown", RawFnHandler(sys_lchown));
    table.install_raw(Syscall::Utime, "utime", RawFnHandler(sys_utime));
    table.install_raw(Syscall::Utimes, "utimes", RawFnHandler(sys_utimes));
    table.install_raw(Syscall::Futimesat, "futimesat", RawFnHandler(sys_futimesat));
    table.install_raw(Syscall::Reboot, "reboot", RawFnHandler(sys_reboot));
    table.install_raw(
        Syscall::KexecLoad,
        "kexec_load",
        RawFnHandler(sys_kexec_load),
    );
    table.install_raw(
        Syscall::KexecFileLoad,
        "kexec_file_load",
        RawFnHandler(sys_kexec_file_load),
    );
    table.install_raw(Syscall::Utimensat, "utimensat", RawFnHandler(sys_utimensat));
    // Batch 15: credential gaps (real/effective/fs uid+gid).
    table.install_raw(Syscall::Geteuid, "geteuid", RawFnHandler(sys_geteuid));
    table.install_raw(Syscall::Getegid, "getegid", RawFnHandler(sys_getegid));
    table.install_raw(Syscall::Getpgrp, "getpgrp", RawFnHandler(sys_getpgrp));
    table.install_raw(Syscall::Setreuid, "setreuid", RawFnHandler(sys_setreuid));
    table.install_raw(Syscall::Setregid, "setregid", RawFnHandler(sys_setregid));
    table.install_raw(Syscall::Setfsuid, "setfsuid", RawFnHandler(sys_setfsuid));
    table.install_raw(Syscall::Setfsgid, "setfsgid", RawFnHandler(sys_setfsgid));
    table.install_raw(Syscall::Readahead, "readahead", RawFnHandler(sys_readahead));
    table.install_raw(
        Syscall::SyncFileRange,
        "sync_file_range",
        RawFnHandler(sys_sync_file_range),
    );
    // Batch 8: protection keys + cross-AS bulk copy.
    table.install_raw(
        Syscall::PkeyAlloc,
        "pkey_alloc",
        RawFnHandler(sys_pkey_alloc),
    );
    table.install_raw(Syscall::PkeyFree, "pkey_free", RawFnHandler(sys_pkey_free));
    table.install_raw(
        Syscall::PkeyMprotect,
        "pkey_mprotect",
        RawFnHandler(sys_pkey_mprotect),
    );
    table.install_raw(
        Syscall::ProcessVmReadv,
        "process_vm_readv",
        RawFnHandler(sys_process_vm_readv),
    );
    table.install_raw(
        Syscall::ProcessVmWritev,
        "process_vm_writev",
        RawFnHandler(sys_process_vm_writev),
    );
    // Batch 9: NUMA mempolicy, extended scheduling, clock adjust, introspection.
    table.install_raw(Syscall::Mbind, "mbind", RawFnHandler(sys_mbind));
    table.install_raw(
        Syscall::SetMempolicy,
        "set_mempolicy",
        RawFnHandler(sys_set_mempolicy),
    );
    table.install_raw(
        Syscall::GetMempolicy,
        "get_mempolicy",
        RawFnHandler(sys_get_mempolicy),
    );
    table.install_raw(
        Syscall::SchedSetattr,
        "sched_setattr",
        RawFnHandler(sys_sched_setattr),
    );
    table.install_raw(
        Syscall::SchedGetattr,
        "sched_getattr",
        RawFnHandler(sys_sched_getattr),
    );
    table.install_raw(Syscall::Adjtimex, "adjtimex", RawFnHandler(sys_adjtimex));
    table.install_raw(
        Syscall::ClockAdjtime,
        "clock_adjtime",
        RawFnHandler(sys_clock_adjtime),
    );
    table.install_raw(
        Syscall::PidfdGetfd,
        "pidfd_getfd",
        RawFnHandler(sys_pidfd_getfd),
    );
    table.install_raw(Syscall::Kcmp, "kcmp", RawFnHandler(sys_kcmp));
    // Batch 10: vectored + extended I/O.
    table.install_raw(Syscall::Readv, "readv", RawFnHandler(sys_readv));
    table.install_raw(Syscall::Preadv2, "preadv2", RawFnHandler(sys_preadv2));
    table.install_raw(Syscall::Pwritev2, "pwritev2", RawFnHandler(sys_pwritev2));
    table.install_raw(Syscall::Tee, "tee", RawFnHandler(sys_tee));
    table.install_raw(Syscall::Vmsplice, "vmsplice", RawFnHandler(sys_vmsplice));
    table.install_raw(
        Syscall::Select,
        "select",
        RawFnHandler(crate::select::sys_select),
    );
    table.install_raw(
        Syscall::Pselect6,
        "pselect6",
        RawFnHandler(crate::select::sys_pselect6),
    );
    table.install_raw(
        Syscall::EpollCreate,
        "epoll_create1",
        RawFnHandler(crate::epoll::sys_epoll_create1),
    );
    // x86_64 213. A separate syscall from epoll_create1, not an alias:
    // arg0 is a size the kernel validates, not a flag word.
    table.install_raw(
        Syscall::EpollCreateLegacy,
        "epoll_create",
        RawFnHandler(crate::epoll::sys_epoll_create),
    );
    // x86_64 284. Likewise separate from eventfd2: it has no flag word.
    table.install_raw(Syscall::EventfdLegacy, "eventfd", RawFnHandler(sys_eventfd));
    table.install_raw(
        Syscall::EpollCtl,
        "epoll_ctl",
        RawFnHandler(crate::epoll::sys_epoll_ctl),
    );
    table.install_raw(
        Syscall::EpollWait,
        "epoll_wait",
        RawFnHandler(crate::epoll::sys_epoll_wait),
    );
    table.install_raw(
        Syscall::EpollPwait,
        "epoll_pwait",
        RawFnHandler(crate::epoll::sys_epoll_pwait),
    );
    table.install_raw(
        Syscall::EpollPwait2,
        "epoll_pwait2",
        RawFnHandler(crate::epoll::sys_epoll_pwait2),
    );
    table.install_raw(
        Syscall::PerfEventOpen,
        "perf_event_open",
        RawFnHandler(crate::perf_event::sys_perf_event_open),
    );

    // Loadable kernel modules.
    table.install_raw(
        Syscall::InitModule,
        "init_module",
        RawFnHandler(sys_init_module),
    );
    table.install_raw(
        Syscall::FinitModule,
        "finit_module",
        RawFnHandler(sys_finit_module),
    );
    table.install_raw(
        Syscall::DeleteModule,
        "delete_module",
        RawFnHandler(sys_delete_module),
    );

    // Linux kernel-AIO (libaio) — synchronous backend. See the `aio`
    // module below and [[narf-libaio-sync-backend]].
    table.install_raw(
        Syscall::IoSetup,
        "io_setup",
        RawFnHandler(aio::sys_io_setup),
    );
    table.install_raw(
        Syscall::IoDestroy,
        "io_destroy",
        RawFnHandler(aio::sys_io_destroy),
    );
    table.install_raw(
        Syscall::IoSubmit,
        "io_submit",
        RawFnHandler(aio::sys_io_submit),
    );
    table.install_raw(
        Syscall::IoGetevents,
        "io_getevents",
        RawFnHandler(aio::sys_io_getevents),
    );
    table.install_raw(
        Syscall::IoCancel,
        "io_cancel",
        RawFnHandler(aio::sys_io_cancel),
    );
    table.install_raw(
        Syscall::IoPgetevents,
        "io_pgetevents",
        RawFnHandler(aio::sys_io_pgetevents),
    );

    // Auto-wire both delivery hooks so any kernel that uses
    // `install_core_syscalls` gets the async + sync signal paths
    // on for free. Idempotent.
    install_signal_delivery_hook(default_signal_delivery);
    install_sync_signal_hook(default_sync_signal_delivery);
}

// ══════════════════════════════════════════════════════════════════════
// Linux kernel-AIO (libaio) — synchronous backend
// See [[narf-libaio-sync-backend]].
//
// NARF's filesystems are in-memory/fast and the executor is cooperative,
// so a real async DMA/threadpool engine buys nothing. Instead each
// submitted `iocb` is executed *synchronously* at `io_submit` time and
// its `io_event` is queued immediately; `io_getevents` just drains the
// queue. glibc/libaio callers (submit → reap) are correct against this
// backend: they never observe an in-flight request.
//
// The per-task `io_context` table mirrors the shape of the other
// tid-keyed tables in this file (an `IrqSafeSpinLock<Option<BTreeMap>>`
// installed lazily, swept in `release_task_tables`).
//
// SMAP RIGOUR: every user-pointer access here — the `iocb *` array, each
// 64-byte `iocb` body, the `io_event` output array, the `aio_context_t`
// out/in words — goes through `copy_from_user` / `copy_to_user`, which
// bracket the transfer with STAC/CLAC. A raw deref of a user VA #PFs
// under SMAP; there are deliberately no raw user derefs below.
// ══════════════════════════════════════════════════════════════════════
/// The live AIO `aio_nr` total, for tests positioning the `fs.aio-max-nr`
/// ceiling relative to contexts earlier cases still hold.
pub(crate) fn aio_test_nr() -> u64 {
    aio::__test_aio_nr()
}

mod aio {
    use super::{
        copy_from_user, copy_to_user, current_address_space, current_mlock_authority,
        current_task_id, mapping_limits, validate_user_range, SyscallReturn, TrapContext,
        MMAP_CURSOR,
    };
    use alloc::collections::{BTreeMap, VecDeque};
    use alloc::sync::Arc;
    use alloc::vec::Vec;
    use narf_filesystem::FileOps;
    use narf_lib::sync::IrqSafeSpinLock;

    // ── errno constants (negated on return, Linux convention) ────────
    use crate::errno::wire::{EAGAIN, EBADF, EFAULT, EINTR, EINVAL, ENOMEM};

    // ── Linux <uapi/linux/aio_abi.h> opcodes ─────────────────────────
    const IOCB_CMD_PREAD: u16 = 0;
    const IOCB_CMD_PWRITE: u16 = 1;
    const IOCB_CMD_FSYNC: u16 = 2;
    const IOCB_CMD_FDSYNC: u16 = 3;
    const IOCB_CMD_NOOP: u16 = 6;
    const IOCB_CMD_PREADV: u16 = 7;
    const IOCB_CMD_PWRITEV: u16 = 8;

    // aio_flags bits.
    const IOCB_FLAG_RESFD: u32 = 1 << 0;

    // Struct sizes (repr(C), LP64) — verified against aio_abi.h.
    const IOCB_SIZE: usize = 64;
    const IO_EVENT_SIZE: usize = 32;

    // The most requests one io_submit takes; a longer list is cut short.
    const AIO_BATCH_MAX: usize = 65536;

    // `sizeof(struct aio_ring)`, and the page it is laid out in.
    const AIO_RING_HEADER: u64 = 32;
    const AIO_RING_PAGE: u64 = 4096;

    /// `ctx->nr_events` for an `io_setup` of `nr_events`: the events the
    /// completion ring has slots for. `None` for a ring past Linux's limit.
    ///
    /// Linux ref: `ioctx_alloc()`, which allows for batching on every CPU and
    /// doubles, and `aio_setup_ring()`, which fills the last page.
    fn ring_events(nr_events: u32) -> Option<usize> {
        let per_cpu = narf_lib::smp::cpu_count().max(1).saturating_mul(4);
        let events = u64::from(nr_events.max(per_cpu)) * 2;
        if events > 0x1000_0000 / IO_EVENT_SIZE as u64 {
            return None;
        }
        let bytes = AIO_RING_HEADER + (events + 2) * IO_EVENT_SIZE as u64;
        let pages = bytes.div_ceil(AIO_RING_PAGE);
        Some(((pages * AIO_RING_PAGE - AIO_RING_HEADER) / IO_EVENT_SIZE as u64) as usize)
    }

    /// A decoded `struct iocb` (Linux <uapi/linux/aio_abi.h>, 64 bytes).
    /// Field order + offsets are load-bearing; see `decode_iocb`.
    struct Iocb {
        aio_data: u64,       // off 0  — echoed into io_event.data
        aio_lio_opcode: u16, // off 16
        aio_fildes: u32,     // off 20
        aio_buf: u64,        // off 24
        aio_nbytes: u64,     // off 32
        aio_offset: i64,     // off 40
        aio_flags: u32,      // off 56
        aio_resfd: u32,      // off 60
    }

    /// Decode a 64-byte `iocb` from a kernel buffer previously filled by
    /// `copy_from_user`. Offsets per aio_abi.h:
    ///   0  u64 aio_data
    ///   8  u32 aio_key
    ///   12 u32 aio_rw_flags
    ///   16 u16 aio_lio_opcode
    ///   18 s16 aio_reqprio
    ///   20 u32 aio_fildes
    ///   24 u64 aio_buf
    ///   32 u64 aio_nbytes
    ///   40 s64 aio_offset
    ///   48 u64 aio_reserved2
    ///   56 u32 aio_flags
    ///   60 u32 aio_resfd
    fn decode_iocb(b: &[u8; IOCB_SIZE]) -> Iocb {
        let u32_at = |o: usize| u32::from_le_bytes(b[o..o + 4].try_into().unwrap());
        let u64_at = |o: usize| u64::from_le_bytes(b[o..o + 8].try_into().unwrap());
        Iocb {
            aio_data: u64_at(0),
            aio_lio_opcode: u16::from_le_bytes(b[16..18].try_into().unwrap()),
            aio_fildes: u32_at(20),
            aio_buf: u64_at(24),
            aio_nbytes: u64_at(32),
            aio_offset: i64::from_le_bytes(b[40..48].try_into().unwrap()),
            aio_flags: u32_at(56),
            aio_resfd: u32_at(60),
        }
    }

    /// Encode a `struct io_event` (32 bytes): data, obj, res, res2.
    fn encode_event(data: u64, obj: u64, res: i64, res2: i64) -> [u8; IO_EVENT_SIZE] {
        let mut out = [0u8; IO_EVENT_SIZE];
        out[0..8].copy_from_slice(&data.to_le_bytes());
        out[8..16].copy_from_slice(&obj.to_le_bytes());
        out[16..24].copy_from_slice(&res.to_le_bytes());
        out[24..32].copy_from_slice(&res2.to_le_bytes());
        out
    }

    /// A completed AIO request, staged for `io_getevents`.
    #[derive(Clone, Copy)]
    struct Completion {
        data: u64, // echoes iocb.aio_data
        obj: u64,  // the user `iocb *` pointer
        res: i64,  // bytes transferred, or -errno
    }

    /// One AIO context: a bounded completion queue.
    struct AioContext {
        /// Events this context reserved against the system-wide `aio_nr`.
        /// Charged at `io_setup` and refunded when the context goes away,
        /// through `io_destroy` or the exit sweep.
        nr_events: u32,
        /// Slots of the completion ring ([`ring_events`]). One stays free, as
        /// in Linux's `reqs_available`.
        ring_events: usize,
        completions: VecDeque<Completion>,
        /// One mapped page returned as the opaque context handle to a real
        /// user process. libaio probes `ctx + 16` before deciding whether it
        /// can consume Linux's mmap completion ring. The zeroed header does
        /// not carry Linux's ring magic, so libaio safely uses the syscall
        /// path that this synchronous backend implements instead.
        libaio_guard_page: Option<u64>,
    }

    impl AioContext {
        /// `get_reqs_available()`: how many of `wanted` requests can be taken
        /// now. A completion keeps its slot until it is reaped. The queue has
        /// room for that many more when this returns.
        fn reserve(&mut self, wanted: usize) -> usize {
            let free = (self.ring_events - 1).saturating_sub(self.completions.len());
            let taken = wanted.min(free);
            if self.completions.try_reserve(taken).is_err() {
                return 0;
            }
            taken
        }
    }

    /// Linux's global `aio_nr`: the sum of every live context's `nr_events`,
    /// held against `fs.aio-max-nr`. It used to be stored per context and
    /// never read -- the field was literally named `_nr_events` -- so the
    /// knob bounded nothing and a task could mint contexts reserving any
    /// number of events at all.
    static AIO_NR: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

    /// Charge `n` events against `fs.aio-max-nr`, or refuse.
    ///
    /// Linux ref: `ioctx_alloc()` in fs/aio.c, which answers EAGAIN when
    /// `aio_nr + max_reqs` exceeds the ceiling or wraps.
    fn aio_charge(n: u32) -> bool {
        use core::sync::atomic::Ordering;
        let max = narf_filesystem::procfs::sys_fs::aio_max_nr();
        let mut cur = AIO_NR.load(Ordering::Relaxed);
        loop {
            let next = match cur.checked_add(n as u64) {
                Some(v) if v <= max => v,
                _ => return false,
            };
            match AIO_NR.compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Relaxed) {
                Ok(_) => return true,
                Err(observed) => cur = observed,
            }
        }
    }

    /// The live `aio_nr` total. Test-only: a case that wants to exercise the
    /// ceiling has to position it relative to whatever earlier cases left
    /// charged, since contexts they still hold are legitimately counted.
    pub(crate) fn __test_aio_nr() -> u64 {
        AIO_NR.load(core::sync::atomic::Ordering::Relaxed)
    }

    /// Refund a context's reservation.
    fn aio_refund(n: u32) {
        use core::sync::atomic::Ordering;
        let _ = AIO_NR.fetch_update(Ordering::AcqRel, Ordering::Relaxed, |cur| {
            Some(cur.saturating_sub(n as u64))
        });
    }

    /// Per-task context table: tid → (ctx_id → AioContext). A real user
    /// process receives a mapped guard-page address as its id so libaio's
    /// implementation-private ring probe is safe. Kernel-only tests have no
    /// user address space to map, and keep using a unique non-zero token.
    static AIO_CONTEXTS: IrqSafeSpinLock<Option<BTreeMap<u64, BTreeMap<u64, AioContext>>>> =
        IrqSafeSpinLock::new(None);

    /// Monotonic context-id source. Starts at 1 so a freshly minted id is
    /// always non-zero (Linux requires the caller's `*ctx_idp` to be zero
    /// on entry and writes a non-zero id).
    static NEXT_CTX_ID: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(1);

    fn mint_ctx_id() -> u64 {
        NEXT_CTX_ID.fetch_add(1, core::sync::atomic::Ordering::Relaxed)
    }

    /// Reserve and materialize the one-page libaio context guard.
    ///
    /// Linux returns an `aio_context_t` that points to an mmap'd completion
    /// ring. libaio's `io_getevents` first reads `ctx + 16` to discover that
    /// fast path, even when it will immediately fall back to the syscall.
    /// Returning a small integer therefore turns a normal LVM startup probe
    /// into a userspace page fault. NARF's completions stay in the kernel
    /// queue, so a zeroed page deliberately declines the private fast path
    /// while preserving the safe opaque-pointer contract.
    fn map_libaio_guard_page() -> Result<Option<u64>, i64> {
        let Some(as_ref) = current_address_space() else {
            // Kernel-test syscall contexts have no active user address space.
            return Ok(None);
        };

        let frame = narf_memory::alloc_frame().map_err(|_| ENOMEM)?;
        let phys = frame.start_address();
        // SAFETY: `phys` is a fresh frame exclusively owned by this setup.
        // A zero magic at offset 16 makes libaio use its syscall slow path.
        unsafe {
            core::ptr::write_bytes(phys.kernel_mut_ptr::<u8>(), 0, 4096);
        }
        let base = MMAP_CURSOR.fetch_add(4096, core::sync::atomic::Ordering::Relaxed);
        let region = narf_memory::Region {
            base: narf_memory::VirtAddr::new(base),
            len: 4096,
            perms: narf_memory::RegionPerms::READ | narf_memory::RegionPerms::WRITE,
            phys: alloc::vec![phys].into(),
        };
        // `aio_setup_ring` maps the ring with `do_mmap`.
        let limits = mapping_limits(current_task_id(), current_mlock_authority());
        if as_ref.map_region_within(region, limits).is_err() {
            narf_memory::free_frame(narf_memory::PhysFrame::new(phys));
            return Err(ENOMEM);
        }
        // SAFETY: the region was just registered in the caller's live AS.
        if unsafe { as_ref.materialize() }.is_err() {
            // Unmapping returns the owned frame to the allocator. It is okay
            // if a concurrent exit already removed the address space.
            let _ = as_ref.unmap_region(narf_memory::VirtAddr::new(base));
            return Err(ENOMEM);
        }
        Ok(Some(base))
    }

    /// Run `f` with the calling task's context map, creating the outer
    /// table + per-task entry lazily.
    fn with_task_ctxs<R>(tid: u64, f: impl FnOnce(&mut BTreeMap<u64, AioContext>) -> R) -> R {
        let mut g = AIO_CONTEXTS.lock();
        let outer = g.get_or_insert_with(BTreeMap::new);
        let inner = outer.entry(tid).or_default();
        f(inner)
    }

    /// Exit-time sweep: drop every context (and its queued completions)
    /// owned by `tid`. Called from `release_task_tables` so a process that
    /// forgets `io_destroy` doesn't leak. See [[narf-libaio-sync-backend]].
    pub(super) fn release_task_aio(tid: u64) {
        let mut refund = 0u32;
        if let Some(outer) = AIO_CONTEXTS.lock().as_mut() {
            if let Some(inner) = outer.remove(&tid) {
                refund = inner
                    .values()
                    .map(|c| c.nr_events)
                    .fold(0, u32::saturating_add);
            }
        }
        // Refund off the table lock: a task that forgets `io_destroy` must
        // not leak its reservation against `fs.aio-max-nr` either.
        aio_refund(refund);
    }

    // ── io_setup(nr_events, aio_context_t *ctx_idp) ──────────────────
    pub(super) fn sys_io_setup(ctx: &mut dyn TrapContext) {
        let args = *ctx.args();
        let nr_events = args.arg0 as u32;
        let ctx_idp = args.arg1;

        // Linux rejects nr_events == 0 and requires *ctx_idp be zero on
        // entry. Validate + read the in/out word before charging resources.
        if ctx_idp == 0 || validate_user_range(ctx_idp, 8).is_err() {
            ctx.set_return(SyscallReturn::ok(EFAULT as u64));
            return;
        }
        let mut previous = [0u8; 8];
        // SAFETY: `ctx_idp` range-validated above; copy_from_user brackets
        // the 8-byte read with STAC/CLAC.
        if unsafe { copy_from_user(&mut previous, ctx_idp) }.is_err() {
            ctx.set_return(SyscallReturn::ok(EFAULT as u64));
            return;
        }
        if u64::from_le_bytes(previous) != 0 {
            ctx.set_return(SyscallReturn::ok(EINVAL as u64));
            return;
        }
        if nr_events == 0 {
            ctx.set_return(SyscallReturn::ok(EINVAL as u64));
            return;
        }

        // `ioctx_alloc()` tests the ring's size before `aio_max_nr`.
        let Some(ring_events) = ring_events(nr_events) else {
            ctx.set_return(SyscallReturn::ok(EINVAL as u64));
            return;
        };

        // `fs.aio-max-nr` bounds the sum of every live context's reservation.
        if !aio_charge(nr_events) {
            ctx.set_return(SyscallReturn::ok(EAGAIN as u64));
            return;
        }

        let libaio_guard_page = match map_libaio_guard_page() {
            Ok(page) => page,
            Err(errno) => {
                aio_refund(nr_events);
                ctx.set_return(SyscallReturn::ok(errno as u64));
                return;
            }
        };
        let id = libaio_guard_page.unwrap_or_else(mint_ctx_id);
        let tid = current_task_id();
        with_task_ctxs(tid, |m| {
            m.insert(
                id,
                AioContext {
                    nr_events,
                    ring_events,
                    completions: VecDeque::new(),
                    libaio_guard_page,
                },
            );
        });

        // SAFETY: `ctx_idp` range-validated above; copy_to_user brackets
        // the 8-byte write with STAC/CLAC.
        if unsafe { copy_to_user(ctx_idp, &id.to_le_bytes()) }.is_err() {
            // Roll back the context we just minted so it doesn't leak — the
            // reservation with it.
            let removed = with_task_ctxs(tid, |m| m.remove(&id));
            if let (Some(removed), Some(as_ref)) = (removed, current_address_space()) {
                if let Some(page) = removed.libaio_guard_page {
                    let _quiesced = as_ref.quiesce_swap();
                    let _ = as_ref.unmap_region(narf_memory::VirtAddr::new(page));
                }
            }
            aio_refund(nr_events);
            ctx.set_return(SyscallReturn::ok(EFAULT as u64));
            return;
        }
        ctx.set_return(SyscallReturn::ok(0));
    }

    // ── io_destroy(aio_context_t ctx) ────────────────────────────────
    pub(super) fn sys_io_destroy(ctx: &mut dyn TrapContext) {
        let ctx_id = ctx.args().arg0;
        let tid = current_task_id();
        let removed = with_task_ctxs(tid, |m| m.remove(&ctx_id));
        if let Some(gone) = removed {
            if let (Some(page), Some(as_ref)) = (gone.libaio_guard_page, current_address_space()) {
                let _quiesced = as_ref.quiesce_swap();
                let _ = as_ref.unmap_region(narf_memory::VirtAddr::new(page));
            }
            aio_refund(gone.nr_events);
            ctx.set_return(SyscallReturn::ok(0));
        } else {
            ctx.set_return(SyscallReturn::ok(EINVAL as u64));
        }
    }

    // ── io_cancel(ctx, iocb *, io_event *result) ─────────────────────
    // Synchronous completions are already done → never cancellable.
    pub(super) fn sys_io_cancel(ctx: &mut dyn TrapContext) {
        ctx.set_return(SyscallReturn::ok(EINVAL as u64));
    }

    /// `aio_read` and `aio_write` (fs/aio.c): one PREAD, PWRITE, PREADV or
    /// PWRITEV. The access mode, the user range, `rw_verify_area`, the file
    /// size limit and the transfer itself are those of `pread64`, `pwrite64`,
    /// `preadv` and `pwritev`. Returns bytes moved or -errno.
    ///
    /// Unlike those calls Linux has no FMODE_PREAD test here: a stream moves
    /// its next bytes. A stream that is not ready is -EAGAIN, blocking
    /// descriptor or not, because this backend cannot leave a request in
    /// flight.
    fn do_rw(
        ctx: &mut dyn TrapContext,
        tid: u64,
        file: &super::CopyFdEndpoint,
        iocb: &Iocb,
        is_write: bool,
        vectored: bool,
    ) -> i64 {
        let permitted = if is_write {
            file.writable()
        } else {
            file.readable()
        };
        if !permitted {
            return EBADF;
        }
        // `if (unlikely(!file->f_op->read_iter)) return -EINVAL;`: a
        // directory has none, and neither has any file whose positions are
        // addresses (FOP_UNSIGNED_OFFSET).
        if file.ops.as_dir().is_some() || file.ops.unsigned_offsets() {
            return EINVAL;
        }
        if is_write {
            if let Some(lock) = file.ops.tty_write_lock() {
                return write_tty(ctx, file, lock, iocb, vectored).unwrap_or_else(|errno| -errno);
            }
        }
        let (buf, len) = (iocb.aio_buf, iocb.aio_nbytes as usize);
        let offset = iocb.aio_offset as u64;
        let moved = match (vectored, is_write) {
            (true, _) => rw_iovecs(tid, file, buf, len, offset, is_write),
            (false, true) => super::handler_sys_pwrite64::write_at(tid, file, buf, len, offset),
            (false, false) => super::handler_sys_pread64::read_at(file, buf, len, offset),
        };
        match moved {
            Ok(moved) => moved as i64,
            // `aio_rw_done`: other requests of the call may be done, so it
            // cannot be run again.
            Err(narf_lib::errno::ERESTARTSYS) => EINTR,
            Err(errno) => -errno,
        }
    }

    /// A write to a tty, which is written whole before `io_submit` returns, as
    /// `tty_write` does it. The error is a positive errno; a signal is `EINTR`
    /// (`aio_rw_done`).
    fn write_tty(
        ctx: &mut dyn TrapContext,
        file: &super::CopyFdEndpoint,
        lock: narf_filesystem::devfs_pty::PtyWriter<'_>,
        iocb: &Iocb,
        vectored: bool,
    ) -> Result<i64, i64> {
        use super::TtyWriteEnd;
        let (buf, len) = (iocb.aio_buf, iocb.aio_nbytes as usize);
        let iovecs = if vectored {
            super::import_rw_iovecs(buf, len).map_err(|errno| errno as i64)?
        } else {
            super::validate_rw_user_range(buf, len).map_err(|errno| errno as i64)?;
            Vec::new()
        };
        let count: usize = if vectored {
            iovecs.iter().map(|iov| iov.len).sum()
        } else {
            len
        };
        super::rw_verify_area_file(file.ops.as_ref(), iocb.aio_offset as u64, count)?;
        let count = count.min(super::LINUX_MAX_RW_COUNT);
        let (done, end) = super::write_tty(ctx, file, lock, count, &mut |offset, len| {
            if vectored {
                return super::handler_sys_writev::gather_iovecs(&iovecs, offset, len);
            }
            // SAFETY: the complete source range was validated above; the
            // guarded copy still catches a racing unmap.
            unsafe { super::copy_from_user_vec(buf + offset as u64, len) }
        });
        match end {
            _ if done != 0 => Ok(done as i64),
            TtyWriteEnd::Written => Ok(0),
            TtyWriteEnd::Errno(errno) => Err(errno),
            TtyWriteEnd::Interrupted => Err(super::EINTR),
            TtyWriteEnd::NoStack => Err(super::EAGAIN),
        }
    }

    /// The vectored half of [`do_rw`]: `aio_buf` carries the iovec array and
    /// `aio_nbytes` its length. The error is a positive errno, as in the
    /// bodies it shares with `preadv` and `pwritev`.
    fn rw_iovecs(
        tid: u64,
        file: &super::CopyFdEndpoint,
        iov_ptr: u64,
        iovcnt: usize,
        offset: u64,
        is_write: bool,
    ) -> Result<usize, i64> {
        let iovecs = super::import_rw_iovecs(iov_ptr, iovcnt).map_err(|errno| errno as i64)?;
        let count: usize = iovecs.iter().map(|iov| iov.len).sum();
        super::rw_verify_area_file(file.ops.as_ref(), offset, count)?;
        if count == 0 {
            return Ok(0);
        }
        super::transfer_iovecs_at(tid, file, &iovecs, count, offset, is_write, 0)
            .map(|(_, moved)| moved)
    }

    /// `eventfd_ctx_fdget(aio_resfd)`: only an eventfd can be told of a
    /// completion. -EBADF for a descriptor that is not open, -EINVAL for one
    /// that is anything else.
    fn completion_eventfd(tid: u64, fd_no: u32) -> Result<Arc<dyn FileOps>, i64> {
        let file = super::copy_fd_endpoint(tid, fd_no).ok_or(EBADF)?;
        let is_eventfd = file
            .ops
            .as_any()
            .is_some_and(|any| any.is::<crate::io_mux::EventFd>());
        if is_eventfd {
            Ok(file.ops)
        } else {
            Err(EINVAL)
        }
    }

    /// Execute one decoded iocb synchronously; return its `res` (bytes or
    /// -errno).
    ///
    /// `__io_submit_one`: the file is taken first (`fget`, to which an
    /// `O_PATH` descriptor is not open) and the eventfd second, and a request
    /// that names either wrongly does nothing. Both are held for the whole
    /// request, whatever another thread does to the descriptor numbers.
    fn execute_iocb(ctx: &mut dyn TrapContext, tid: u64, iocb: &Iocb) -> i64 {
        let file = super::copy_fd_endpoint(tid, iocb.aio_fildes);
        let resfd = (iocb.aio_flags & IOCB_FLAG_RESFD != 0)
            .then(|| completion_eventfd(tid, iocb.aio_resfd));
        let res = match (&file, &resfd) {
            (None, _) if iocb.aio_lio_opcode != IOCB_CMD_NOOP => EBADF,
            (_, Some(Err(errno))) => *errno,
            // NOOP: nothing to do, and no file to do it to.
            (None, _) => 0,
            (Some(file), _) => run_iocb(ctx, tid, file, iocb),
        };
        // `eventfd_signal(iocb->ki_eventfd)` when the completion is posted.
        if let Some(Ok(eventfd)) = &resfd {
            eventfd.signal_eventfd();
        }
        res
    }

    /// The opcode switch of `__io_submit_one`, on an open file.
    fn run_iocb(
        ctx: &mut dyn TrapContext,
        tid: u64,
        file: &super::CopyFdEndpoint,
        iocb: &Iocb,
    ) -> i64 {
        match iocb.aio_lio_opcode {
            IOCB_CMD_PREAD => do_rw(ctx, tid, file, iocb, false, false),
            IOCB_CMD_PWRITE => do_rw(ctx, tid, file, iocb, true, false),
            IOCB_CMD_PREADV => do_rw(ctx, tid, file, iocb, false, true),
            IOCB_CMD_PWRITEV => do_rw(ctx, tid, file, iocb, true, true),
            IOCB_CMD_FSYNC | IOCB_CMD_FDSYNC => {
                let data_only = iocb.aio_lio_opcode == IOCB_CMD_FDSYNC;
                match super::handler_sys_fsync::sync_file(
                    &file.ops,
                    file.description.clone(),
                    data_only,
                ) {
                    Ok(()) => 0,
                    Err(errno) => -errno,
                }
            }
            IOCB_CMD_NOOP => 0,
            _ => EINVAL,
        }
    }

    // ── io_submit(ctx, long nr, iocb **iocbpp) ───────────────────────
    pub(super) fn sys_io_submit(ctx: &mut dyn TrapContext) {
        let args = *ctx.args();
        let ctx_id = args.arg0;
        let nr = args.arg1 as i64;
        let iocbpp = args.arg2;
        let tid = current_task_id();

        // A negative count or an unknown context → -EINVAL. A list longer
        // than the ring is cut to it (`if (nr > ctx->nr_events)`).
        let taken = usize::try_from(nr).ok().and_then(|nr| {
            with_task_ctxs(tid, |m| {
                m.get_mut(&ctx_id).map(|c| {
                    let nr = nr.min(c.ring_events).min(AIO_BATCH_MAX);
                    (nr, c.reserve(nr))
                })
            })
        });
        let Some((nr, room)) = taken else {
            ctx.set_return(SyscallReturn::ok(EINVAL as u64));
            return;
        };
        if nr == 0 {
            ctx.set_return(SyscallReturn::ok(0));
            return;
        }

        // The user pointer array is `nr` little-endian u64 pointers.
        // SAFETY: copy_from_user_vec validates + brackets the array read.
        let ptr_bytes = match unsafe { super::copy_from_user_vec(iocbpp, nr * 8) } {
            Ok(b) => b,
            Err(_) => {
                ctx.set_return(SyscallReturn::ok(EFAULT as u64));
                return;
            }
        };

        let mut submitted: i64 = 0;
        let mut pending: Vec<Completion> = Vec::new();
        let room = match pending.try_reserve_exact(room) {
            Ok(()) => room,
            Err(_) => 0,
        };
        for i in 0..nr {
            let uptr = u64::from_le_bytes(ptr_bytes[i * 8..i * 8 + 8].try_into().unwrap());

            // Read the 64-byte iocb body.
            let mut iocb_bytes = [0u8; IOCB_SIZE];
            // SAFETY: copy_from_user range-validates `uptr` + brackets the read.
            if unsafe { copy_from_user(&mut iocb_bytes, uptr) }.is_err() {
                // Linux: return the count submitted so far, or -errno if
                // the very first iocb fails.
                if submitted == 0 {
                    ctx.set_return(SyscallReturn::ok(EFAULT as u64));
                    return;
                }
                break;
            }
            let iocb = decode_iocb(&iocb_bytes);

            // `aio_get_req()`: a request needs a free slot in the ring
            // before it does anything.
            if pending.len() == room {
                if submitted == 0 {
                    ctx.set_return(SyscallReturn::ok(EAGAIN as u64));
                    return;
                }
                break;
            }

            // Execute synchronously; a bad fd is NOT a syscall error — it
            // surfaces as io_event.res = -EBADF.
            let res = execute_iocb(ctx, tid, &iocb);

            pending.push(Completion {
                data: iocb.aio_data,
                obj: uptr,
                res,
            });
            submitted += 1;
        }

        // Stage all completions on the context queue, which `reserve` made
        // room in.
        with_task_ctxs(tid, |m| {
            if let Some(c) = m.get_mut(&ctx_id) {
                for comp in pending {
                    c.completions.push_back(comp);
                }
            }
        });

        ctx.set_return(SyscallReturn::ok(submitted as u64));
    }

    // ── io_getevents(ctx, min_nr, nr, io_event *events, timespec *) ──
    pub(super) fn sys_io_getevents(ctx: &mut dyn TrapContext) {
        let args = *ctx.args();
        let ctx_id = args.arg0;
        let _min_nr = args.arg1 as i64;
        let nr = args.arg2 as i64;
        let events_ptr = args.arg3;
        // arg4 = timespec* timeout — ignored: completions are synchronous
        // so events are already queued; we never need to block. This is the
        // documented cooperative simplification (return available count).
        let tid = current_task_id();

        // Unknown context → -EINVAL.
        let known = with_task_ctxs(tid, |m| m.contains_key(&ctx_id));
        if !known {
            ctx.set_return(SyscallReturn::ok(EINVAL as u64));
            return;
        }
        if nr < 0 {
            ctx.set_return(SyscallReturn::ok(EINVAL as u64));
            return;
        }
        if nr == 0 {
            ctx.set_return(SyscallReturn::ok(0));
            return;
        }
        if events_ptr == 0
            || validate_user_range(events_ptr, (nr as usize) * IO_EVENT_SIZE).is_err()
        {
            ctx.set_return(SyscallReturn::ok(EFAULT as u64));
            return;
        }

        // Drain up to `nr` completions. We copy each 32-byte io_event out
        // individually so a mid-array EFAULT only loses that event.
        let mut count: i64 = 0;
        for slot in 0..(nr as usize) {
            let comp = with_task_ctxs(tid, |m| {
                m.get_mut(&ctx_id).and_then(|c| c.completions.pop_front())
            });
            let comp = match comp {
                Some(c) => c,
                None => break, // queue drained
            };
            let ev = encode_event(comp.data, comp.obj, comp.res, 0);
            let dst = events_ptr + (slot as u64) * IO_EVENT_SIZE as u64;
            // SAFETY: `events_ptr` range-validated above for the whole
            // array; copy_to_user brackets each 32-byte write.
            if unsafe { copy_to_user(dst, &ev) }.is_err() {
                // Re-queue the popped completion at the front so it isn't
                // lost, then stop.
                with_task_ctxs(tid, |m| {
                    if let Some(c) = m.get_mut(&ctx_id) {
                        c.completions.push_front(comp);
                    }
                });
                break;
            }
            count += 1;
        }
        ctx.set_return(SyscallReturn::ok(count as u64));
    }

    /// `fs/aio.c::SYSCALL_DEFINE6(io_pgetevents)` — x86_64 333, generic 292.
    ///
    /// ```text
    /// if (timeout && unlikely(get_timespec64(&ts, timeout)))  return -EFAULT;
    /// if (usig && copy_from_user(&ksig, usig, sizeof(ksig)))  return -EFAULT;
    /// ret = set_user_sigmask(ksig.sigmask, ksig.sigsetsize);
    /// if (ret) return ret;
    /// ret = do_io_getevents(ctx_id, min_nr, nr, events, timeout ? &ts : NULL);
    /// interrupted = signal_pending(current);
    /// restore_saved_sigmask_unless(interrupted);
    /// if (interrupted && !ret) ret = -ERESTARTNOHAND;
    /// ```
    ///
    /// `io_getevents` with a signal mask applied for the duration, which is
    /// the same shape `ppoll`/`pselect`/`epoll_pwait` have and exists for the
    /// same reason: a caller that wants to be woken by a signal must unblock
    /// it, and doing that around the call rather than inside it leaves a
    /// window where the signal arrives and is lost.
    ///
    /// The first five arguments are `io_getevents`'s, in the same registers,
    /// so the body is reached directly rather than through a reshaping
    /// wrapper — only the sixth is new.
    pub(super) fn sys_io_pgetevents(ctx: &mut dyn TrapContext) {
        const AIO_SIGSET_LEN: usize = 16;
        let args = *ctx.args();
        let timeout = args.arg4;
        let usig = args.arg5;

        // `get_timespec64` runs FIRST, before the sigset is even read. NARF's
        // `io_getevents` does not block — completions are synchronous, so
        // events are already queued — but the fault this raises is observable
        // whether or not the value is then used, and skipping the read would
        // accept a pointer Linux rejects.
        if timeout != 0 {
            let mut ts = [0u8; 16];
            // SAFETY: `timeout` is the user `struct __kernel_timespec`;
            // copy_from_user range-validates it and brackets the read.
            if unsafe { copy_from_user(&mut ts, timeout) }.is_err() {
                ctx.set_return(SyscallReturn::ok(EFAULT as u64));
                return;
            }
        }

        let mut old_mask = None;
        if usig != 0 {
            let mut buf = [0u8; AIO_SIGSET_LEN];
            // SAFETY: `usig` is the user `struct __aio_sigset`
            // `{ const sigset_t *sigmask; size_t sigsetsize; }`.
            if unsafe { copy_from_user(&mut buf, usig) }.is_err() {
                ctx.set_return(SyscallReturn::ok(EFAULT as u64));
                return;
            }
            let sigmask = u64::from_ne_bytes(buf[0..8].try_into().unwrap());
            let sigsetsize = u64::from_ne_bytes(buf[8..16].try_into().unwrap());
            // `set_user_sigmask` tests the POINTER before the size:
            //
            //     if (!umask) return 0;
            //     if (sigsetsize != sizeof(sigset_t)) return -EINVAL;
            //
            // so a NULL sigmask with a nonsense size is accepted, and only a
            // real mask has its size checked. Checking the size first — the
            // obvious way — would reject a call Linux allows.
            if sigmask != 0 {
                if sigsetsize != 8 {
                    ctx.set_return(SyscallReturn::ok(EINVAL as u64));
                    return;
                }
                let mut mask_buf = [0u8; 8];
                // SAFETY: `sigmask` is the user `sigset_t`, size checked to
                // be 8 immediately above.
                if unsafe { copy_from_user(&mut mask_buf, sigmask) }.is_err() {
                    ctx.set_return(SyscallReturn::ok(EFAULT as u64));
                    return;
                }
                let mask = u64::from_ne_bytes(mask_buf);
                let task = current_task_id();
                old_mask = Some(crate::handlers::set_signal_mask_for_task(task, mask));
            }
        }

        // Whether anything was available to reap, sampled BEFORE the call.
        // `ERESTARTNOHAND` below is conditional on `!ret` — the number of
        // events reaped — and `TrapContext` has no way to read a return that
        // was just set, so this stands in for it: `io_getevents` returns a
        // nonzero count exactly when the queue had something in it.
        let tid = current_task_id();
        let had_completions = with_task_ctxs(tid, |m| {
            m.get(&args.arg0).is_some_and(|c| !c.completions.is_empty())
        });

        sys_io_getevents(ctx);

        if let Some(old) = old_mask {
            // `restore_saved_sigmask_unless(interrupted)`: Linux leaves the
            // mask swapped when a signal is pending, so the handler runs
            // under the caller's chosen mask and `sigreturn` puts the old one
            // back. NARF has no saved-sigmask slot for that hand-off, so the
            // mask is restored here either way — the thing it must not do is
            // leave the caller permanently under a mask it asked for only for
            // the duration of this call.
            let interrupted = super::is_signal_pending(tid);
            crate::handlers::set_signal_mask_for_task(tid, old);
            // `if (interrupted && !ret) ret = -ERESTARTNOHAND;` — a signal
            // arrived and nothing was reaped, so the call says EINTR rather
            // than a bare 0, which a caller would read as "no completions
            // yet" and loop on, never seeing the signal it unblocked to
            // receive. Only when nothing was reaped: a call that DID return
            // events must report them, or they are lost. NARF maps
            // ERESTARTNOHAND to EINTR at the syscall boundary, as
            // `sys_rt_sigsuspend` does.
            if interrupted && !had_completions {
                ctx.set_return(crate::errno::to_ret(crate::errno::EINTR));
            }
        }
    }
}

// ── per-syscall handlers (auto-split from handlers.rs) ──
#[path = "sys_access_chmod_chown.rs"]
mod handler_sys_access_chmod_chown;
#[path = "sys_adjtimex.rs"]
mod handler_sys_adjtimex;
#[path = "sys_arch_prctl.rs"]
mod handler_sys_arch_prctl;
#[path = "sys_at2_reshape.rs"]
mod handler_sys_at2_reshape;
#[cfg(feature = "native-ring")]
#[path = "sys_bootstrap.rs"]
mod handler_sys_bootstrap;
#[path = "sys_bpf.rs"]
mod handler_sys_bpf;
#[path = "sys_bpf_attach.rs"]
mod handler_sys_bpf_attach;
#[path = "sys_bpf_btf.rs"]
mod handler_sys_bpf_btf;
#[path = "sys_bpf_info.rs"]
mod handler_sys_bpf_info;
#[path = "sys_bpf_pin.rs"]
mod handler_sys_bpf_pin;
#[path = "sys_brk.rs"]
mod handler_sys_brk;
#[path = "sys_capget.rs"]
mod handler_sys_capget;
#[path = "sys_capset.rs"]
mod handler_sys_capset;
#[path = "sys_chdir.rs"]
mod handler_sys_chdir;
#[path = "sys_chdir_for_test.rs"]
mod handler_sys_chdir_for_test;
#[path = "sys_chmod.rs"]
mod handler_sys_chmod;
#[path = "sys_chroot.rs"]
mod handler_sys_chroot;
#[path = "sys_chroot_for_test.rs"]
mod handler_sys_chroot_for_test;
#[path = "sys_clock_adjtime.rs"]
mod handler_sys_clock_adjtime;
#[path = "sys_clock_getres.rs"]
mod handler_sys_clock_getres;
#[path = "sys_clock_gettime.rs"]
mod handler_sys_clock_gettime;
#[path = "sys_clock_settime.rs"]
mod handler_sys_clock_settime;
#[path = "sys_clone.rs"]
mod handler_sys_clone;
#[path = "sys_clone3.rs"]
mod handler_sys_clone3;
#[path = "sys_close.rs"]
mod handler_sys_close;
#[path = "sys_close_range.rs"]
mod handler_sys_close_range;
#[path = "sys_copy_file_range.rs"]
mod handler_sys_copy_file_range;
#[path = "sys_creat.rs"]
mod handler_sys_creat;
#[path = "sys_delete_module.rs"]
mod handler_sys_delete_module;
#[path = "sys_dup.rs"]
mod handler_sys_dup;
#[path = "sys_dup2.rs"]
mod handler_sys_dup2;
#[path = "sys_dup3.rs"]
mod handler_sys_dup3;
#[path = "sys_eventfd.rs"]
mod handler_sys_eventfd;
#[path = "sys_execve.rs"]
mod handler_sys_execve;
#[path = "sys_execveat.rs"]
mod handler_sys_execveat;
#[path = "sys_exit_group.rs"]
mod handler_sys_exit_group;
#[path = "sys_exit_task.rs"]
mod handler_sys_exit_task;
#[path = "sys_fadvise64.rs"]
mod handler_sys_fadvise64;
#[path = "sys_fallocate.rs"]
mod handler_sys_fallocate;
#[path = "sys_fb_connect.rs"]
mod handler_sys_fb_connect;
#[path = "sys_fb_disconnect.rs"]
mod handler_sys_fb_disconnect;
#[path = "sys_fb_flush_wait.rs"]
mod handler_sys_fb_flush_wait;
#[path = "sys_fb_info.rs"]
mod handler_sys_fb_info;
#[path = "sys_fb_ring_map.rs"]
mod handler_sys_fb_ring_map;
#[path = "sys_fchdir.rs"]
mod handler_sys_fchdir;
#[path = "sys_fchmod_or_fchown.rs"]
mod handler_sys_fchmod_or_fchown;
#[path = "sys_fchmodat.rs"]
mod handler_sys_fchmodat;
#[path = "sys_fchmodat_or_fchownat.rs"]
mod handler_sys_fchmodat_or_fchownat;
#[path = "sys_fcntl.rs"]
mod handler_sys_fcntl;
#[path = "sys_fgetxattr.rs"]
mod handler_sys_fgetxattr;
#[path = "sys_finit_module.rs"]
mod handler_sys_finit_module;
#[path = "sys_firmware_install.rs"]
mod handler_sys_firmware_install;
#[path = "sys_flistxattr.rs"]
mod handler_sys_flistxattr;
#[path = "sys_flock.rs"]
mod handler_sys_flock;
#[path = "sys_fork.rs"]
mod handler_sys_fork;
#[path = "sys_fremovexattr.rs"]
mod handler_sys_fremovexattr;
#[path = "sys_fsetxattr.rs"]
mod handler_sys_fsetxattr;
#[path = "sys_fstat_linux.rs"]
mod handler_sys_fstat_linux;
#[path = "sys_fstatfs.rs"]
mod handler_sys_fstatfs;
#[path = "sys_fsync.rs"]
mod handler_sys_fsync;
#[path = "sys_ftruncate.rs"]
mod handler_sys_ftruncate;
#[path = "sys_futex.rs"]
mod handler_sys_futex;
#[path = "sys_futex_requeue.rs"]
mod handler_sys_futex_requeue;
#[path = "sys_futex_wait.rs"]
mod handler_sys_futex_wait;
#[path = "sys_futex_waitv.rs"]
mod handler_sys_futex_waitv;
#[path = "sys_futex_wake.rs"]
mod handler_sys_futex_wake;
#[path = "sys_futimesat.rs"]
mod handler_sys_futimesat;
#[path = "sys_get_mempolicy.rs"]
mod handler_sys_get_mempolicy;
#[path = "sys_get_robust_list.rs"]
mod handler_sys_get_robust_list;
#[path = "sys_getcpu.rs"]
mod handler_sys_getcpu;
#[path = "sys_getcwd.rs"]
mod handler_sys_getcwd;
#[path = "sys_getdents.rs"]
mod handler_sys_getdents;
#[path = "sys_getdents64.rs"]
mod handler_sys_getdents64;
#[path = "sys_getegid.rs"]
mod handler_sys_getegid;
#[path = "sys_geteuid.rs"]
mod handler_sys_geteuid;
#[path = "sys_getgid.rs"]
mod handler_sys_getgid;
#[path = "sys_getgroups.rs"]
mod handler_sys_getgroups;
#[path = "sys_gethostname.rs"]
mod handler_sys_gethostname;
#[path = "sys_getpgid.rs"]
mod handler_sys_getpgid;
#[path = "sys_getpgrp.rs"]
mod handler_sys_getpgrp;
#[path = "sys_getpid.rs"]
mod handler_sys_getpid;
#[path = "sys_getppid.rs"]
mod handler_sys_getppid;
#[path = "sys_getpriority.rs"]
mod handler_sys_getpriority;
#[path = "sys_getrandom.rs"]
mod handler_sys_getrandom;
#[path = "sys_getresgid.rs"]
mod handler_sys_getresgid;
#[path = "sys_getresuid.rs"]
mod handler_sys_getresuid;
#[path = "sys_getrlimit.rs"]
mod handler_sys_getrlimit;
#[path = "sys_getrusage.rs"]
mod handler_sys_getrusage;
#[path = "sys_getsid.rs"]
mod handler_sys_getsid;
#[path = "sys_gettid.rs"]
mod handler_sys_gettid;
#[path = "sys_gettimeofday.rs"]
mod handler_sys_gettimeofday;
#[path = "sys_getuid.rs"]
mod handler_sys_getuid;
#[path = "sys_getxattr.rs"]
mod handler_sys_getxattr;
#[path = "sys_init_module.rs"]
mod handler_sys_init_module;
#[path = "sys_ioctl.rs"]
mod handler_sys_ioctl;
#[path = "sys_ioprio_get.rs"]
mod handler_sys_ioprio_get;
#[path = "sys_ioprio_set.rs"]
mod handler_sys_ioprio_set;
#[path = "sys_kcmp.rs"]
mod handler_sys_kcmp;
#[path = "sys_kill.rs"]
mod handler_sys_kill;
#[path = "sys_link.rs"]
mod handler_sys_link;
#[path = "sys_linkat.rs"]
mod handler_sys_linkat;
#[path = "sys_listdir.rs"]
mod handler_sys_listdir;
#[path = "sys_listxattr.rs"]
mod handler_sys_listxattr;
#[path = "sys_lseek.rs"]
mod handler_sys_lseek;
#[path = "sys_lstat_linux.rs"]
mod handler_sys_lstat_linux;
#[path = "sys_madvise.rs"]
mod handler_sys_madvise;
#[path = "sys_mbind.rs"]
mod handler_sys_mbind;
pub(crate) use handler_sys_mbind::in_vma_transaction;
#[path = "sys_membarrier.rs"]
mod handler_sys_membarrier;
#[path = "sys_memfd_create.rs"]
mod handler_sys_memfd_create;
#[path = "sys_memfd_secret.rs"]
mod handler_sys_memfd_secret;
#[path = "sys_migrate_pages.rs"]
mod handler_sys_migrate_pages;
#[path = "sys_mincore.rs"]
mod handler_sys_mincore;
#[path = "sys_mkdir.rs"]
mod handler_sys_mkdir;
#[path = "sys_mkdirat.rs"]
mod handler_sys_mkdirat;
#[path = "sys_mknod.rs"]
mod handler_sys_mknod;
#[path = "sys_mknodat.rs"]
mod handler_sys_mknodat;
#[path = "sys_mlock.rs"]
mod handler_sys_mlock;
#[path = "sys_mlock2.rs"]
mod handler_sys_mlock2;
#[path = "sys_mlockall.rs"]
mod handler_sys_mlockall;
#[path = "sys_mmap.rs"]
mod handler_sys_mmap;
pub(crate) use handler_sys_mmap::{load_file_demand_page, path_noexec, user_fixed_floor};
#[path = "sys_mount.rs"]
mod handler_sys_mount;
pub(crate) use handler_sys_mount::mount_point_of;
#[path = "sys_mount_for_test.rs"]
mod handler_sys_mount_for_test;
#[path = "sys_move_pages.rs"]
mod handler_sys_move_pages;
pub(crate) use handler_sys_move_pages::{
    migrate_registry_shared_page, move_registry_frame, registry_page_mappings,
};
#[path = "sys_cachestat.rs"]
mod handler_sys_cachestat;
#[path = "sys_file_attr.rs"]
mod handler_sys_file_attr;
#[path = "sys_kexec.rs"]
mod handler_sys_kexec;
#[cfg(feature = "container")]
#[path = "sys_listns.rs"]
mod handler_sys_listns;
#[path = "sys_mprotect.rs"]
mod handler_sys_mprotect;
#[path = "sys_mremap.rs"]
mod handler_sys_mremap;
#[path = "sys_mseal.rs"]
mod handler_sys_mseal;
#[path = "sys_msgget.rs"]
mod handler_sys_msgget;
#[path = "sys_msync.rs"]
mod handler_sys_msync;
#[path = "sys_munlock.rs"]
mod handler_sys_munlock;
#[path = "sys_munlockall.rs"]
mod handler_sys_munlockall;
#[path = "sys_munmap.rs"]
mod handler_sys_munmap;
#[path = "sys_name_to_handle_at.rs"]
mod handler_sys_name_to_handle_at;
#[path = "sys_newfstatat_linux.rs"]
mod handler_sys_newfstatat_linux;
#[path = "sys_noop_ok.rs"]
mod handler_sys_noop_ok;
#[path = "sys_open_by_handle_at.rs"]
mod handler_sys_open_by_handle_at;
#[path = "sys_open_linux.rs"]
mod handler_sys_open_linux;
#[path = "sys_openat.rs"]
pub(crate) mod handler_sys_openat;
#[path = "sys_openat2.rs"]
mod handler_sys_openat2;
#[path = "sys_pause.rs"]
mod handler_sys_pause;
#[path = "sys_personality.rs"]
mod handler_sys_personality;
#[path = "sys_pidfd_getfd.rs"]
mod handler_sys_pidfd_getfd;
#[path = "sys_pidfd_open.rs"]
mod handler_sys_pidfd_open;
#[path = "sys_pidfd_send_signal.rs"]
mod handler_sys_pidfd_send_signal;
#[path = "sys_pipe.rs"]
mod handler_sys_pipe;
#[path = "sys_pipe2.rs"]
mod handler_sys_pipe2;
#[path = "sys_pivot_root.rs"]
mod handler_sys_pivot_root;
#[path = "sys_pivot_root_for_test.rs"]
mod handler_sys_pivot_root_for_test;
#[path = "sys_pkey_alloc.rs"]
mod handler_sys_pkey_alloc;
#[path = "sys_pkey_free.rs"]
mod handler_sys_pkey_free;
#[path = "sys_pkey_mprotect.rs"]
mod handler_sys_pkey_mprotect;
#[path = "sys_prctl.rs"]
mod handler_sys_prctl;
#[path = "sys_pread64.rs"]
mod handler_sys_pread64;
#[path = "sys_preadv.rs"]
mod handler_sys_preadv;
#[path = "sys_preadv2.rs"]
mod handler_sys_preadv2;
#[path = "sys_prlimit64.rs"]
mod handler_sys_prlimit64;
#[path = "sys_process_madvise.rs"]
mod handler_sys_process_madvise;
#[path = "sys_process_mrelease.rs"]
mod handler_sys_process_mrelease;
#[path = "sys_process_vm_readv.rs"]
mod handler_sys_process_vm_readv;
#[path = "sys_process_vm_writev.rs"]
mod handler_sys_process_vm_writev;
#[path = "sys_ptrace.rs"]
mod handler_sys_ptrace;
#[path = "sys_pwrite64.rs"]
mod handler_sys_pwrite64;
#[path = "sys_pwritev.rs"]
mod handler_sys_pwritev;
#[path = "sys_pwritev2.rs"]
mod handler_sys_pwritev2;
#[path = "sys_quotactl.rs"]
mod handler_sys_quotactl;
#[path = "sys_read.rs"]
mod handler_sys_read;
#[path = "sys_readahead.rs"]
mod handler_sys_readahead;
#[path = "sys_readlink.rs"]
mod handler_sys_readlink;
#[path = "sys_readlinkat.rs"]
mod handler_sys_readlinkat;
#[path = "sys_readv.rs"]
mod handler_sys_readv;
#[path = "sys_reboot.rs"]
mod handler_sys_reboot;
#[path = "sys_removexattr.rs"]
mod handler_sys_removexattr;
#[path = "sys_rename.rs"]
mod handler_sys_rename;
#[path = "sys_renameat.rs"]
mod handler_sys_renameat;
#[path = "sys_renameat2.rs"]
mod handler_sys_renameat2;
#[path = "sys_restart_syscall.rs"]
mod handler_sys_restart_syscall;
#[cfg(feature = "native-ring")]
#[path = "sys_ring_kick.rs"]
mod handler_sys_ring_kick;
#[path = "sys_rmdir.rs"]
mod handler_sys_rmdir;
#[path = "sys_rseq.rs"]
mod handler_sys_rseq;
#[path = "sys_rt_sigaction.rs"]
mod handler_sys_rt_sigaction;
#[path = "sys_rt_sigpending.rs"]
mod handler_sys_rt_sigpending;
#[path = "sys_rt_sigqueueinfo.rs"]
mod handler_sys_rt_sigqueueinfo;
#[path = "sys_rt_sigsuspend.rs"]
mod handler_sys_rt_sigsuspend;
#[path = "sys_rt_sigtimedwait.rs"]
mod handler_sys_rt_sigtimedwait;
#[path = "sys_rt_tgsigqueueinfo.rs"]
mod handler_sys_rt_tgsigqueueinfo;
#[path = "sys_sched_get_priority_max.rs"]
mod handler_sys_sched_get_priority_max;
#[path = "sys_sched_get_priority_min.rs"]
mod handler_sys_sched_get_priority_min;
#[path = "sys_sched_getaffinity.rs"]
mod handler_sys_sched_getaffinity;
#[path = "sys_sched_getattr.rs"]
mod handler_sys_sched_getattr;
#[path = "sys_sched_getparam.rs"]
mod handler_sys_sched_getparam;
#[path = "sys_sched_getscheduler.rs"]
mod handler_sys_sched_getscheduler;
#[path = "sys_sched_rr_get_interval.rs"]
mod handler_sys_sched_rr_get_interval;
#[path = "sys_sched_setaffinity.rs"]
mod handler_sys_sched_setaffinity;
#[path = "sys_sched_setattr.rs"]
mod handler_sys_sched_setattr;
#[path = "sys_sched_setparam.rs"]
mod handler_sys_sched_setparam;
#[path = "sys_sched_setscheduler.rs"]
mod handler_sys_sched_setscheduler;
#[path = "sys_seccomp.rs"]
mod handler_sys_seccomp;
#[path = "sys_semget.rs"]
mod handler_sys_semget;
#[path = "sys_sendfile.rs"]
mod handler_sys_sendfile;
#[path = "sys_set_mempolicy.rs"]
mod handler_sys_set_mempolicy;
#[path = "sys_set_mempolicy_home_node.rs"]
mod handler_sys_set_mempolicy_home_node;
#[path = "sys_set_robust_list.rs"]
mod handler_sys_set_robust_list;
#[path = "sys_set_tid_address.rs"]
mod handler_sys_set_tid_address;
#[path = "sys_setdomainname.rs"]
mod handler_sys_setdomainname;
#[path = "sys_setfsgid.rs"]
mod handler_sys_setfsgid;
#[path = "sys_setfsuid.rs"]
mod handler_sys_setfsuid;
#[path = "sys_setgid.rs"]
mod handler_sys_setgid;
#[path = "sys_setgroups.rs"]
mod handler_sys_setgroups;
#[path = "sys_sethostname.rs"]
mod handler_sys_sethostname;
#[path = "sys_setns.rs"]
mod handler_sys_setns;
#[path = "sys_setpgid.rs"]
mod handler_sys_setpgid;
#[path = "sys_setpriority.rs"]
mod handler_sys_setpriority;
#[path = "sys_setregid.rs"]
mod handler_sys_setregid;
#[path = "sys_setresgid.rs"]
mod handler_sys_setresgid;
#[path = "sys_setresuid.rs"]
mod handler_sys_setresuid;
#[path = "sys_setreuid.rs"]
mod handler_sys_setreuid;
#[path = "sys_setrlimit.rs"]
mod handler_sys_setrlimit;
#[path = "sys_setsid.rs"]
mod handler_sys_setsid;
#[path = "sys_settimeofday.rs"]
mod handler_sys_settimeofday;
#[path = "sys_setuid.rs"]
mod handler_sys_setuid;
#[path = "sys_setxattr.rs"]
mod handler_sys_setxattr;
#[path = "sys_syslog.rs"]
mod handler_sys_syslog;
pub use handler_sys_syslog::__test_syslog_reset;
#[cfg(feature = "container")]
#[path = "nsfs.rs"]
mod handler_nsfs;
#[path = "sys_shmat.rs"]
mod handler_sys_shmat;
#[path = "sys_shmctl.rs"]
mod handler_sys_shmctl;
#[path = "sys_shmdt.rs"]
mod handler_sys_shmdt;
#[path = "sys_shmem_create.rs"]
mod handler_sys_shmem_create;
#[path = "sys_shmem_destroy.rs"]
mod handler_sys_shmem_destroy;
#[path = "sys_shmem_map.rs"]
mod handler_sys_shmem_map;
#[path = "sys_shmget_compat.rs"]
mod handler_sys_shmget_compat;
#[path = "sys_sigaction.rs"]
mod handler_sys_sigaction;
#[path = "sys_sigaltstack.rs"]
mod handler_sys_sigaltstack;
#[path = "sys_signalfd.rs"]
mod handler_sys_signalfd;
#[path = "sys_sigprocmask.rs"]
mod handler_sys_sigprocmask;
#[path = "sys_sigreturn.rs"]
mod handler_sys_sigreturn;
#[path = "sys_sleep.rs"]
mod handler_sys_sleep;
#[path = "sys_sock_register_buf.rs"]
mod handler_sys_sock_register_buf;
#[path = "sys_sock_send_zc.rs"]
mod handler_sys_sock_send_zc;
#[path = "sys_socket.rs"]
mod handler_sys_socket;
#[path = "sys_socket_accept.rs"]
mod handler_sys_socket_accept;
#[path = "sys_socket_accept4.rs"]
mod handler_sys_socket_accept4;
#[path = "sys_socket_bind.rs"]
mod handler_sys_socket_bind;
#[path = "sys_socket_connect.rs"]
mod handler_sys_socket_connect;
#[path = "sys_socket_get_addr.rs"]
mod handler_sys_socket_get_addr;
#[path = "sys_socket_getpeername.rs"]
mod handler_sys_socket_getpeername;
#[path = "sys_socket_getsockname.rs"]
mod handler_sys_socket_getsockname;
#[path = "sys_socket_getsockopt.rs"]
mod handler_sys_socket_getsockopt;
#[path = "sys_socket_listen.rs"]
mod handler_sys_socket_listen;
#[path = "sys_socket_recv.rs"]
mod handler_sys_socket_recv;
#[path = "sys_socket_recvmmsg.rs"]
mod handler_sys_socket_recvmmsg;
#[path = "sys_socket_recvmsg.rs"]
mod handler_sys_socket_recvmsg;
#[path = "sys_socket_send.rs"]
mod handler_sys_socket_send;
#[path = "sys_socket_sendmmsg.rs"]
mod handler_sys_socket_sendmmsg;
#[path = "sys_socket_sendmsg.rs"]
mod handler_sys_socket_sendmsg;
#[path = "sys_socket_setsockopt.rs"]
mod handler_sys_socket_setsockopt;
#[path = "sys_socket_shutdown.rs"]
mod handler_sys_socket_shutdown;
#[path = "sys_socketpair.rs"]
mod handler_sys_socketpair;
#[path = "sys_splice.rs"]
mod handler_sys_splice;
#[path = "sys_stat_linux.rs"]
mod handler_sys_stat_linux;
#[path = "sys_statfs.rs"]
mod handler_sys_statfs;
#[path = "sys_statmount.rs"]
mod handler_sys_statmount;
#[path = "sys_statx.rs"]
mod handler_sys_statx;
#[path = "sys_swapon.rs"]
mod handler_sys_swapon;
#[path = "sys_symlink.rs"]
mod handler_sys_symlink;
#[path = "sys_symlinkat.rs"]
mod handler_sys_symlinkat;
#[path = "sys_sync.rs"]
mod handler_sys_sync;
#[path = "sys_sync_file_range.rs"]
mod handler_sys_sync_file_range;
#[path = "sys_syncfs.rs"]
mod handler_sys_syncfs;
#[path = "sys_sysinfo.rs"]
mod handler_sys_sysinfo;
#[path = "sys_tcgetattr.rs"]
mod handler_sys_tcgetattr;
#[path = "sys_tcsetattr.rs"]
mod handler_sys_tcsetattr;
#[path = "sys_tee.rs"]
mod handler_sys_tee;
#[path = "sys_tgkill.rs"]
mod handler_sys_tgkill;
#[path = "sys_time.rs"]
mod handler_sys_time;
#[path = "sys_timerfd_create.rs"]
mod handler_sys_timerfd_create;
#[path = "sys_timerfd_gettime.rs"]
mod handler_sys_timerfd_gettime;
#[path = "sys_timerfd_settime.rs"]
mod handler_sys_timerfd_settime;
#[path = "sys_times.rs"]
mod handler_sys_times;
#[path = "sys_tkill.rs"]
mod handler_sys_tkill;
#[path = "sys_truncate.rs"]
mod handler_sys_truncate;
#[path = "sys_umask.rs"]
mod handler_sys_umask;
#[path = "sys_umount2.rs"]
mod handler_sys_umount2;
#[path = "sys_umount2_for_test.rs"]
mod handler_sys_umount2_for_test;
#[path = "sys_uname.rs"]
mod handler_sys_uname;
#[path = "sys_xattrat.rs"]
mod handler_sys_xattrat;
use handler_sys_rename::{probe_rename_side, RenameSide};
pub(crate) use handler_sys_uname::UTS_RELEASE;
#[path = "sys_unlink.rs"]
mod handler_sys_unlink;
#[path = "sys_unlinkat.rs"]
mod handler_sys_unlinkat;
#[path = "sys_unshare.rs"]
mod handler_sys_unshare;
#[path = "sys_utime.rs"]
mod handler_sys_utime;
#[path = "sys_utimensat.rs"]
mod handler_sys_utimensat;
#[path = "sys_utimes.rs"]
mod handler_sys_utimes;
#[path = "sys_vhangup.rs"]
mod handler_sys_vhangup;
#[path = "sys_vmsplice.rs"]
mod handler_sys_vmsplice;
#[path = "sys_wait4.rs"]
mod handler_sys_wait4;
#[path = "sys_waitid.rs"]
mod handler_sys_waitid;
#[path = "sys_write.rs"]
mod handler_sys_write;
#[path = "sys_writev.rs"]
mod handler_sys_writev;
#[path = "sys_yield.rs"]
mod handler_sys_yield;

#[allow(unused_imports)]
pub(crate) use handler_sys_arch_prctl::*;
#[allow(unused_imports)]
pub(crate) use handler_sys_bpf::*;
pub(crate) use handler_sys_bpf_attach::*;
#[allow(unused_imports)]
pub(crate) use handler_sys_bpf_btf::*;
pub(crate) use handler_sys_bpf_info::*;
pub(crate) use handler_sys_bpf_pin::*;
#[allow(unused_imports)]
pub use handler_sys_chdir_for_test::*;
#[allow(unused_imports)]
pub(crate) use handler_sys_chroot::*;
pub use handler_sys_chroot_for_test::*;
#[allow(unused_imports)]
pub(crate) use handler_sys_clone::*;
#[allow(unused_imports)]
pub(crate) use handler_sys_clone3::*;
#[allow(unused_imports)]
pub(crate) use handler_sys_fstat_linux::*;
#[allow(unused_imports)]
pub(crate) use handler_sys_lstat_linux::*;
#[allow(unused_imports)]
pub(crate) use handler_sys_madvise::*;
#[allow(unused_imports)]
pub use handler_sys_mount_for_test::*;
#[allow(unused_imports)]
pub(crate) use handler_sys_msgget::*;
#[allow(unused_imports)]
pub(crate) use handler_sys_name_to_handle_at::*;
#[allow(unused_imports)]
pub(crate) use handler_sys_newfstatat_linux::*;
#[allow(unused_imports)]
pub(crate) use handler_sys_open_by_handle_at::*;
#[allow(unused_imports)]
pub(crate) use handler_sys_pivot_root::*;
#[allow(unused_imports)]
pub use handler_sys_pivot_root_for_test::*;
#[allow(unused_imports)]
pub(crate) use handler_sys_semget::*;
#[allow(unused_imports)]
pub(crate) use handler_sys_set_tid_address::*;
#[allow(unused_imports)]
pub(crate) use handler_sys_shmat::*;
#[allow(unused_imports)]
pub(crate) use handler_sys_shmctl::*;
#[allow(unused_imports)]
pub(crate) use handler_sys_shmdt::*;
#[allow(unused_imports)]
pub(crate) use handler_sys_shmget_compat::*;
#[allow(unused_imports)]
pub(crate) use handler_sys_stat_linux::*;
#[allow(unused_imports)]
pub(crate) use handler_sys_statx::*;
#[allow(unused_imports)]
pub(crate) use handler_sys_timerfd_gettime::*;
#[allow(unused_imports)]
pub use handler_sys_umount2_for_test::*;
#[allow(unused_imports)]
pub(crate) use {
    handler_sys_access_chmod_chown::{
        sys_access, sys_chown, sys_faccessat, sys_faccessat2, sys_lchown,
    },
    handler_sys_adjtimex::sys_adjtimex,
    handler_sys_at2_reshape::sys_at2_reshape,
    handler_sys_brk::sys_brk,
    handler_sys_cachestat::sys_cachestat,
    handler_sys_capget::sys_capget,
    handler_sys_capset::sys_capset,
    handler_sys_chdir::sys_chdir,
    handler_sys_chmod::sys_chmod,
    handler_sys_clock_adjtime::sys_clock_adjtime,
    handler_sys_clock_getres::sys_clock_getres,
    handler_sys_clock_gettime::sys_clock_gettime,
    handler_sys_clock_settime::sys_clock_settime,
    handler_sys_close::sys_close,
    handler_sys_close_range::sys_close_range,
    handler_sys_copy_file_range::sys_copy_file_range,
    handler_sys_creat::sys_creat,
    handler_sys_delete_module::sys_delete_module,
    handler_sys_dup::sys_dup,
    handler_sys_dup2::sys_dup2,
    handler_sys_dup3::sys_dup3,
    handler_sys_eventfd::sys_eventfd,
    handler_sys_eventfd::sys_eventfd2,
    handler_sys_execve::sys_execve,
    handler_sys_execveat::sys_execveat,
    handler_sys_exit_group::sys_exit_group,
    handler_sys_exit_task::{
        exit_condemned_thread, exit_current_thread, exit_group_current_thread,
        exit_thread_for_exec, sys_exit_task,
    },
    handler_sys_fadvise64::sys_fadvise64,
    handler_sys_fallocate::sys_fallocate,
    handler_sys_fb_connect::sys_fb_connect,
    handler_sys_fb_disconnect::sys_fb_disconnect,
    handler_sys_fb_flush_wait::sys_fb_flush_wait,
    handler_sys_fb_info::sys_fb_info,
    handler_sys_fb_ring_map::sys_fb_ring_map,
    handler_sys_fchdir::sys_fchdir,
    handler_sys_fchmod_or_fchown::{fchmod_fd, fchown_fd, sys_fchmod, sys_fchown},
    handler_sys_fchmodat::{sys_fchmodat, sys_fchmodat2},
    handler_sys_fchmodat_or_fchownat::sys_fchmodat_or_fchownat,
    handler_sys_fcntl::sys_fcntl,
    handler_sys_fgetxattr::sys_fgetxattr,
    handler_sys_file_attr::{sys_file_getattr, sys_file_setattr},
    handler_sys_finit_module::sys_finit_module,
    handler_sys_firmware_install::sys_firmware_install,
    handler_sys_flistxattr::sys_flistxattr,
    handler_sys_flock::sys_flock,
    handler_sys_fork::{sys_fork, sys_vfork},
    handler_sys_fremovexattr::sys_fremovexattr,
    handler_sys_fsetxattr::sys_fsetxattr,
    handler_sys_fstatfs::sys_fstatfs,
    handler_sys_fsync::{sys_fdatasync, sys_fsync},
    handler_sys_ftruncate::sys_ftruncate,
    handler_sys_futex::sys_futex,
    handler_sys_futex_requeue::sys_futex_requeue,
    handler_sys_futex_wait::sys_futex_wait,
    handler_sys_futex_waitv::sys_futex_waitv,
    handler_sys_futex_wake::sys_futex_wake,
    handler_sys_futimesat::sys_futimesat,
    handler_sys_get_mempolicy::sys_get_mempolicy,
    handler_sys_get_robust_list::sys_get_robust_list,
    handler_sys_getcpu::sys_getcpu,
    handler_sys_getcwd::sys_getcwd,
    handler_sys_getdents::sys_getdents,
    handler_sys_getdents64::sys_getdents64,
    handler_sys_getegid::sys_getegid,
    handler_sys_geteuid::sys_geteuid,
    handler_sys_getgid::sys_getgid,
    handler_sys_getgroups::sys_getgroups,
    handler_sys_gethostname::sys_gethostname,
    handler_sys_getpgid::sys_getpgid,
    handler_sys_getpgrp::sys_getpgrp,
    handler_sys_getpid::sys_getpid,
    handler_sys_getppid::sys_getppid,
    handler_sys_getpriority::sys_getpriority,
    handler_sys_getrandom::sys_getrandom,
    handler_sys_getresgid::sys_getresgid,
    handler_sys_getresuid::sys_getresuid,
    handler_sys_getrlimit::sys_getrlimit,
    handler_sys_getrusage::sys_getrusage,
    handler_sys_getsid::sys_getsid,
    handler_sys_gettid::sys_gettid,
    handler_sys_gettimeofday::sys_gettimeofday,
    handler_sys_getuid::sys_getuid,
    handler_sys_getxattr::{sys_getxattr, sys_lgetxattr},
    handler_sys_init_module::sys_init_module,
    handler_sys_ioctl::sys_ioctl,
    handler_sys_ioprio_get::sys_ioprio_get,
    handler_sys_ioprio_set::sys_ioprio_set,
    handler_sys_kcmp::sys_kcmp,
    handler_sys_kexec::{kexec_execute, sys_kexec_file_load, sys_kexec_load},
    handler_sys_kill::sys_kill,
    handler_sys_link::sys_link,
    handler_sys_linkat::sys_linkat,
    handler_sys_listdir::sys_listdir,
    handler_sys_listxattr::{sys_listxattr, sys_llistxattr},
    handler_sys_lseek::sys_lseek,
    handler_sys_mbind::sys_mbind,
    handler_sys_membarrier::sys_membarrier,
    handler_sys_memfd_create::sys_memfd_create,
    handler_sys_memfd_secret::sys_memfd_secret,
    handler_sys_migrate_pages::sys_migrate_pages,
    handler_sys_mincore::sys_mincore,
    handler_sys_mkdir::sys_mkdir,
    handler_sys_mkdirat::sys_mkdirat,
    handler_sys_mknod::sys_mknod,
    handler_sys_mknodat::sys_mknodat,
    handler_sys_mlock::sys_mlock,
    handler_sys_mlock2::sys_mlock2,
    handler_sys_mlockall::sys_mlockall,
    handler_sys_mmap::sys_mmap,
    handler_sys_mount::sys_mount,
    handler_sys_move_pages::sys_move_pages,
    handler_sys_mprotect::sys_mprotect,
    handler_sys_mremap::sys_mremap,
    handler_sys_mseal::{drop_address_space_seals, fork_address_space_seals, sys_mseal},
    handler_sys_msync::sys_msync,
    handler_sys_munlock::sys_munlock,
    handler_sys_munlockall::sys_munlockall,
    handler_sys_munmap::sys_munmap,
    handler_sys_noop_ok::sys_noop_ok,
    handler_sys_open_linux::sys_open_linux,
    handler_sys_openat::{openat_path, sys_openat},
    handler_sys_openat2::sys_openat2,
    handler_sys_pause::sys_pause,
    handler_sys_personality::sys_personality,
    handler_sys_pidfd_getfd::sys_pidfd_getfd,
    handler_sys_pidfd_open::sys_pidfd_open,
    handler_sys_pidfd_send_signal::sys_pidfd_send_signal,
    handler_sys_pipe::sys_pipe,
    handler_sys_pipe2::sys_pipe2,
    handler_sys_pkey_alloc::sys_pkey_alloc,
    handler_sys_pkey_free::sys_pkey_free,
    handler_sys_pkey_mprotect::sys_pkey_mprotect,
    handler_sys_prctl::sys_prctl,
    handler_sys_pread64::sys_pread64,
    handler_sys_preadv::sys_preadv,
    handler_sys_preadv2::sys_preadv2,
    handler_sys_prlimit64::sys_prlimit64,
    handler_sys_process_madvise::sys_process_madvise,
    handler_sys_process_vm_readv::sys_process_vm_readv,
    handler_sys_process_vm_writev::sys_process_vm_writev,
    handler_sys_ptrace::sys_ptrace,
    handler_sys_pwrite64::sys_pwrite64,
    handler_sys_pwritev::sys_pwritev,
    handler_sys_pwritev2::sys_pwritev2,
    handler_sys_quotactl::{sys_quotactl, sys_quotactl_fd},
    handler_sys_read::sys_read,
    handler_sys_readahead::sys_readahead,
    handler_sys_readlink::sys_readlink,
    handler_sys_readlinkat::sys_readlinkat,
    handler_sys_readv::sys_readv,
    handler_sys_reboot::{cad_pid_released, sys_reboot},
    handler_sys_removexattr::{sys_lremovexattr, sys_removexattr},
    handler_sys_rename::{rename_at, sys_rename},
    handler_sys_renameat::sys_renameat,
    handler_sys_renameat2::sys_renameat2,
    handler_sys_restart_syscall::sys_restart_syscall,
    handler_sys_rmdir::{rmdir_absolute, sys_rmdir},
    handler_sys_rseq::sys_rseq,
    handler_sys_rt_sigaction::sys_rt_sigaction,
    handler_sys_rt_sigpending::sys_rt_sigpending,
    handler_sys_rt_sigqueueinfo::sys_rt_sigqueueinfo,
    handler_sys_rt_sigsuspend::sys_rt_sigsuspend,
    handler_sys_rt_sigtimedwait::sys_rt_sigtimedwait,
    handler_sys_rt_tgsigqueueinfo::sys_rt_tgsigqueueinfo,
    handler_sys_sched_get_priority_max::sys_sched_get_priority_max,
    handler_sys_sched_get_priority_min::sys_sched_get_priority_min,
    handler_sys_sched_getaffinity::sys_sched_getaffinity,
    handler_sys_sched_getattr::sys_sched_getattr,
    handler_sys_sched_getparam::sys_sched_getparam,
    handler_sys_sched_getscheduler::sys_sched_getscheduler,
    handler_sys_sched_rr_get_interval::sys_sched_rr_get_interval,
    handler_sys_sched_setaffinity::sys_sched_setaffinity,
    handler_sys_sched_setattr::sys_sched_setattr,
    handler_sys_sched_setparam::sys_sched_setparam,
    handler_sys_sched_setscheduler::sys_sched_setscheduler,
    handler_sys_seccomp::sys_seccomp,
    handler_sys_sendfile::sys_sendfile,
    handler_sys_set_mempolicy::sys_set_mempolicy,
    handler_sys_set_mempolicy_home_node::sys_set_mempolicy_home_node,
    handler_sys_set_robust_list::sys_set_robust_list,
    handler_sys_setdomainname::sys_setdomainname,
    handler_sys_setfsgid::sys_setfsgid,
    handler_sys_setfsuid::sys_setfsuid,
    handler_sys_setgid::sys_setgid,
    handler_sys_setgroups::sys_setgroups,
    handler_sys_sethostname::sys_sethostname,
    handler_sys_setns::sys_setns,
    handler_sys_setpgid::sys_setpgid,
    handler_sys_setpriority::sys_setpriority,
    handler_sys_setregid::sys_setregid,
    handler_sys_setresgid::sys_setresgid,
    handler_sys_setresuid::sys_setresuid,
    handler_sys_setreuid::sys_setreuid,
    handler_sys_setrlimit::sys_setrlimit,
    handler_sys_setsid::sys_setsid,
    handler_sys_settimeofday::sys_settimeofday,
    handler_sys_setuid::sys_setuid,
    handler_sys_setxattr::{sys_lsetxattr, sys_setxattr},
    handler_sys_shmem_create::sys_shmem_create,
    handler_sys_shmem_destroy::sys_shmem_destroy,
    handler_sys_shmem_map::sys_shmem_map,
    handler_sys_sigaction::sys_sigaction,
    handler_sys_sigaltstack::sys_sigaltstack,
    handler_sys_signalfd::sys_signalfd,
    handler_sys_sigprocmask::sys_sigprocmask,
    handler_sys_sigreturn::sys_sigreturn,
    handler_sys_sleep::sys_sleep,
    handler_sys_sock_register_buf::sys_sock_register_buf,
    handler_sys_sock_send_zc::sys_sock_send_zc,
    handler_sys_socket::sys_socket,
    handler_sys_socket_accept::sys_socket_accept,
    handler_sys_socket_accept4::sys_socket_accept4,
    handler_sys_socket_bind::sys_socket_bind,
    handler_sys_socket_connect::sys_socket_connect,
    handler_sys_socket_get_addr::sys_socket_get_addr,
    handler_sys_socket_getpeername::sys_socket_getpeername,
    handler_sys_socket_getsockname::sys_socket_getsockname,
    handler_sys_socket_getsockopt::sys_socket_getsockopt,
    handler_sys_socket_listen::sys_socket_listen,
    handler_sys_socket_recv::sys_socket_recv,
    handler_sys_socket_recvmmsg::sys_socket_recvmmsg,
    handler_sys_socket_recvmsg::sys_socket_recvmsg,
    handler_sys_socket_send::sys_socket_send,
    handler_sys_socket_sendmmsg::sys_socket_sendmmsg,
    handler_sys_socket_sendmsg::sys_socket_sendmsg,
    handler_sys_socket_setsockopt::sys_socket_setsockopt,
    handler_sys_socket_shutdown::sys_socket_shutdown,
    handler_sys_socketpair::sys_socketpair,
    handler_sys_splice::sys_splice,
    handler_sys_statfs::sys_statfs,
    handler_sys_statmount::{sys_listmount, sys_statmount},
    handler_sys_swapon::{device_holds_swap, sys_swapoff, sys_swapon},
    handler_sys_symlink::{symlink_absolute, sys_symlink},
    handler_sys_symlinkat::sys_symlinkat,
    handler_sys_sync::sys_sync,
    handler_sys_sync_file_range::sys_sync_file_range,
    handler_sys_syncfs::sys_syncfs,
    handler_sys_sysinfo::sys_sysinfo,
    handler_sys_tcgetattr::sys_tcgetattr,
    handler_sys_tcsetattr::sys_tcsetattr,
    handler_sys_tee::sys_tee,
    handler_sys_tgkill::sys_tgkill,
    handler_sys_time::sys_time,
    handler_sys_timerfd_create::sys_timerfd_create,
    handler_sys_timerfd_settime::sys_timerfd_settime,
    handler_sys_times::sys_times,
    handler_sys_tkill::sys_tkill,
    handler_sys_truncate::sys_truncate,
    handler_sys_umask::sys_umask,
    handler_sys_umount2::sys_umount2,
    handler_sys_uname::sys_uname,
    handler_sys_unlink::{sys_unlink, unlink_absolute},
    handler_sys_unlinkat::sys_unlinkat,
    handler_sys_unshare::sys_unshare,
    handler_sys_utime::sys_utime,
    handler_sys_utimensat::sys_utimensat,
    handler_sys_utimes::sys_utimes,
    handler_sys_vhangup::sys_vhangup,
    handler_sys_vmsplice::sys_vmsplice,
    handler_sys_wait4::sys_wait4,
    handler_sys_waitid::sys_waitid,
    handler_sys_write::sys_write,
    handler_sys_writev::sys_writev,
    handler_sys_xattrat::{
        sys_getxattrat, sys_listxattrat, sys_removexattrat, sys_setxattrat, xattr_get_at,
        xattr_list_at, xattr_remove_at, xattr_set_at, AT_EMPTY_PATH_ARG, AT_FDCWD_ARG,
        AT_SYMLINK_NOFOLLOW_ARG,
    },
    handler_sys_yield::sys_yield,
};

#[cfg(feature = "native-ring")]
pub(crate) use {handler_sys_bootstrap::sys_bootstrap, handler_sys_ring_kick::sys_ring_kick};

/// Test hook: a kernel TLS receive (`tls_recv`) whose bytes go to `put`.
#[doc(hidden)]
pub(crate) fn __test_tls_recv(
    ctx: &mut dyn TrapContext,
    sock: &crate::socket::SocketFile,
    len: usize,
    flags: u32,
    nonblock: bool,
    control: (u64, u64),
    put: impl FnMut(usize, &[u8]) -> bool,
) -> Option<Result<usize, crate::socket::SockError>> {
    handler_sys_socket_recv::tls_recv(ctx, sock, len, flags, nonblock, None, control, put)
}
