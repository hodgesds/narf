// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

#[allow(unused_imports)]
use super::*;

/// `include/uapi/linux/shm.h`: shmget-only flag bit, distinct from the
/// shmat-side SHM_* values already shared by the handler module.
const SHM_HUGETLB: u64 = 0o4000;
const SHM_NORESERVE: u64 = 0o10000;

/// `shmget(key, size, shmflg)` — create or look up a shared segment with
/// real frame backing.
///
/// `ipc/shm.c::ksys_shmget` hands straight to `ipc/util.c::ipcget`, which
/// splits on IPC_PRIVATE and fixes the order in which the lookup path's three
/// failures win:
///
/// ```text
///   ipcget_public:
///     ipcp = ipc_findkey(ids, key);
///     if (ipcp == NULL) { if (!(flg & IPC_CREAT)) err = -ENOENT;
///                         else err = ops->getnew(ns, params); }
///     else { if (flg & IPC_CREAT && flg & IPC_EXCL) err = -EEXIST;
///            else { err = shm_more_checks(ipcp, params);   /* -EINVAL */
///                   if (!err) err = ipc_check_perms(...);  /* -EACCES */ } }
///
///   newseg:                                       /* the IPC_CREAT path */
///     if (size < SHMMIN || size > ns->shm_ctlmax)      return -EINVAL;
///     if (numpages << PAGE_SHIFT < size)               return -ENOSPC;
///     if (ns->shm_tot + numpages > ns->shm_ctlall)     return -ENOSPC;
///     shp = kmalloc_obj(*shp, ...); if (!shp)          return -ENOMEM;
///     if (shmflg & SHM_HUGETLB) {
///         hs = hstate_sizelog((shmflg >> SHM_HUGE_SHIFT) & SHM_HUGE_MASK);
///         if (!hs) { error = -EINVAL; goto no_file; }
///         ...
///     }
/// ```
///
/// Each of those four codes tells a caller something different and they are
/// not substitutable: -ENOENT means "create it"; -EEXIST means "somebody beat
/// me to it, drop IPC_EXCL and re-open"; -EINVAL on a found key means "the
/// segment is smaller than I need, the two sides disagree about the layout";
/// -EACCES means "it is there but not mine". A launcher that retries on
/// -EEXIST would spin forever on a mis-reported -ENOENT.
pub(crate) fn sys_shmget_compat(ctx: &mut dyn TrapContext) {
    let a = *ctx.args();
    // key_t and shmflg are C ints; only `size` is a full-width size_t. Taking
    // the whole register for shmflg would let junk in the upper half of a
    // caller-saved argument slot reach the flag tests below.
    let key = a.arg0 as u32;
    let size = a.arg1;
    let flg = a.arg2 as u32 as u64;
    #[cfg(feature = "container")]
    let ipc_namespace = current_shm_ipc_ns();
    #[cfg(feature = "container")]
    let ipc_ns = ipc_namespace.id();
    #[cfg(not(feature = "container"))]
    let ipc_ns = current_shm_ipc_ns_id();
    // `ipcget` and what `newseg` refuses before it sets up the backing: `Err` is
    // the call's answer, `Ok` a segment to make. Asked again once the pages are
    // there: they are made with no lock held, because that waits for memory when
    // the nodes of the creator's policy are full. (Linux holds the `shm_ids`
    // rwsem, which sleeps, and makes no pages here.)
    let request = |segs: &alloc::collections::BTreeMap<ShmObjectKey, ShmSegment>| {
        if key != 0 {
            if let Some(((_, id), seg)) = segs
                .iter()
                .find(|((namespace, _), s)| *namespace == ipc_ns && s.key == key && !s.removed)
            {
                let id = *id;
                if flg & IPC_CREAT != 0 && flg & IPC_EXCL != 0 {
                    return Err(errno_ret(EEXIST));
                }
                if size > seg.len {
                    return Err(errno_ret(EINVAL));
                }
                if !shm_ipc_allowed(seg, (flg as u32) & 0o777) {
                    return Err(errno_ret(EACCES));
                }
                return Err(SyscallReturn::ok(id));
            }
            if flg & IPC_CREAT == 0 {
                return Err(errno_ret(ENOENT));
            }
        }
        if size == 0 {
            return Err(errno_ret(EINVAL));
        }
        let v = match shmem_vtable() {
            Some(v) => v,
            None => {
                // No shmem backend wired into this kernel at all — SysV shared
                // memory is absent, not merely unavailable for this request.
                // -ENOSYS is the answer a caller can act on (fall back to a
                // file-backed or anonymous shared mapping).
                //
                // This was `invalid_op()`, whose `value` is 0 — the register the
                // Linux ABI returns — so `shmget` handed back segment id 0 as if
                // it had allocated one, and the caller carried that id into
                // `shmat`.
                return Err(errno_ret(ENOSYS));
            }
        };
        // `newseg`: the namespace's live `shm_ctlmax` / `shm_ctlall` /
        // `shm_ctlmni` (`/proc/sys/kernel/shm{max,all,mni}`), which were three
        // compile-time constants with no files behind them.
        let limits = crate::sysvipc::current_limits();
        let shmmni = limits.shmmni;
        // A tuned `shmmax` cannot exceed what the backing can hold: the
        // allocation would fail later with ENOMEM instead of the EINVAL Linux
        // reports for an oversized request.
        let shmmax = crate::sysvipc::effective_shmmax(&limits).min((v.max_len)());
        if size > shmmax {
            return Err(errno_ret(EINVAL));
        }
        let requested_pages = size.div_ceil(4096);
        let (live_ids, used_pages) = segs
            .iter()
            .filter(|((namespace, _), _)| *namespace == ipc_ns)
            .fold((0usize, 0u64), |(ids, pages), (_, seg)| {
                (
                    ids.saturating_add(usize::from(!seg.removed)),
                    pages.saturating_add(seg.len.div_ceil(4096)),
                )
            });
        let shmall = crate::sysvipc::effective_shmall(&limits);
        if used_pages.saturating_add(requested_pages) > shmall || live_ids >= shmmni {
            return Err(errno_ret(ENOSPC));
        }
        // `newseg`'s hugetlb branch, in Linux's order: after the size -EINVAL and
        // both namespace -ENOSPC gates, before the backing file is set up. NARF
        // has no huge-page backing, so it takes the `!hs` arm the way a kernel
        // built without CONFIG_HUGETLB_PAGE does (`hstate_sizelog()` returns NULL
        // there) and reports -EINVAL. Accepting the flag and quietly handing back
        // a 4 KiB-backed segment is the worse divergence: a caller that asked for
        // huge pages to bound its TLB footprint gets no error and no huge pages,
        // and only discovers it as a performance mystery. Note this is reached
        // only on the create path — Linux never inspects SHM_HUGETLB when
        // `ipc_findkey` resolves an existing key.
        if flg & SHM_HUGETLB != 0 {
            return Err(errno_ret(EINVAL));
        }
        Ok(v)
    };
    let asked = request(
        SHM_SEGMENTS
            .lock()
            .get_or_insert_with(alloc::collections::BTreeMap::new),
    );
    let v = match asked {
        Ok(v) => v,
        Err(answer) => {
            ctx.set_return(answer);
            return;
        }
    };
    let bytes = size_of::<ShmSegment>() as u64;
    let unreclaimable = narf_memory::kmem::KernelItem::SlabUnreclaimable;
    let Some(memory) = narf_memory::KernelCharge::waiting(unreclaimable, bytes) else {
        ctx.set_return(errno_ret(ENOMEM));
        return;
    };
    let memory = alloc::sync::Arc::new(memory);
    // `newseg`: the pages count in `vm_committed_as` from now on. With SHM_NORESERVE
    // they do when the segment gets them, which is now too, so it is not asked for
    // all of them at once: "Do not allow no accounting for OVERCOMMIT_NEVER".
    let pages = size.div_ceil(4096);
    let mut commit = narf_memory::commit::Committed::new();
    if flg & SHM_NORESERVE != 0
        && narf_memory::reclaim::overcommit_mode() != narf_memory::reclaim::OvercommitMode::Never
    {
        commit.settle(pages);
    } else {
        let total_vm = crate::active_user_as().map(|space| space.total_vm());
        if commit.charge(pages, total_vm).is_err() {
            ctx.set_return(errno_ret(ENOMEM));
            return;
        }
    }
    // SysV segments belong to the IPC namespace, not to the creating
    // process. Owner id 0 exempts this backing from the generic per-process
    // shmem exit reaper; IPC_RMID/final detach owns destruction instead.
    let handle = (v.create_segment)(size);
    if handle == 0 {
        ctx.set_return(errno_ret(ENOMEM));
        return;
    }
    let mut g = SHM_SEGMENTS.lock();
    let segs = g.get_or_insert_with(alloc::collections::BTreeMap::new);
    if let Err(answer) = request(segs) {
        // Another call made the key, or took the last of the room, meanwhile.
        drop(g);
        let _ = (v.destroy)(handle);
        ctx.set_return(answer);
        return;
    }
    #[cfg(feature = "container")]
    let shmid = u64::from(ipc_namespace.alloc_shm_id());
    #[cfg(not(feature = "container"))]
    let shmid = SHM_NEXT_ID.fetch_add(1, Ordering::Relaxed);
    let creator = current_task_id();
    let cpid = task_to_pid_raw(creator).unwrap_or(creator);
    let cred = current_ucred();
    segs.insert(
        (ipc_ns, shmid),
        ShmSegment {
            handle,
            key,
            len: size,
            uid: cred.uid,
            gid: cred.gid,
            cuid: cred.uid,
            cgid: cred.gid,
            mode: (flg as u32) & 0o777,
            cpid,
            creator: Some(creator),
            lpid: 0,
            atime: 0,
            dtime: 0,
            ctime: shm_now_seconds(),
            nattch: 0,
            locked: false,
            removed: false,
            _commit: commit,
            _memory: memory,
        },
    );
    SHM_CREATED
        .lock()
        .entry(creator)
        .or_default()
        .insert((ipc_ns, shmid));
    drop(g);
    ctx.set_return(SyscallReturn::ok(shmid));
}
