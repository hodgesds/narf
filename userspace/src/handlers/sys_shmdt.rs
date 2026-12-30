// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

#[allow(unused_imports)]
use super::*;

/// `shmdt(shmaddr)` — detach the System V attachment whose segment begins at
/// `shmaddr`: where `shmat` put it, or `mremap` moved it since.
///
/// `ipc/shm.c::ksys_shmdt` has exactly one failure code, and it is reached
/// two ways:
///
/// ```text
///   int retval = -EINVAL;
///   if (addr & ~PAGE_MASK) return retval;
///   ...
///   for_each_vma(vmi, vma) {
///       if ((vma->vm_ops == &shm_vm_ops) &&
///           (vma->vm_start - addr)/PAGE_SIZE == vma->vm_pgoff) {
///               ... retval = 0; break;
///       }
///   }
///   return retval;
/// ```
///
/// `retval` only ever leaves as 0 or -EINVAL: a misaligned address and an
/// address that names no SysV attachment are indistinguishable to the
/// caller, and detaching a segment that was already IPC_RMID'd is a plain
/// success, not -EIDRM. Every failure exit below therefore reports -EINVAL
/// deliberately — none of them is a stand-in for an unwritten errno.
pub(crate) fn sys_shmdt(ctx: &mut dyn TrapContext) {
    // `shmaddr` is a `char __user *`, so unlike shmid/shmflg it really is the
    // whole register.
    let addr = ctx.args().arg0;
    if addr & 0xFFF != 0 {
        ctx.set_return(errno_ret(EINVAL));
        return;
    }
    let Some(as_ref) = current_address_space() else {
        ctx.set_return(errno_ret(EINVAL));
        return;
    };
    let as_key = shm_as_key(&as_ref);
    let quiesced = as_ref.quiesce_swap();
    let mapping_transaction = shm_mapping_transaction(as_key);
    let mapping_guard = mapping_transaction.lock();
    let detached = as_ref.with_vma_transaction(|| detach_locked(&as_ref, as_key, addr));
    drop(mapping_guard);
    drop(quiesced);
    crate::mapped_file::release_retired(as_ref.identity());
    ctx.set_return(match detached {
        Some(destroy) => {
            if let (Some(handle), Some(vtable)) = (destroy, shmem_vtable()) {
                if handle != 0 {
                    (vtable.destroy)(handle);
                }
            }
            SyscallReturn::ok(0)
        }
        None => errno_ret(EINVAL),
    });
}

/// The two loops of `ksys_shmdt`. The lowest mapping of a segment whose first byte is, or
/// would be, at `addr` goes as a whole, also what `mremap` added past the end of the segment.
/// After it go those of the same `shmat` that fit in the same way and end no later than the
/// segment does. Of an attachment that was made longer and then cut (`mprotect`), the parts
/// past the end of the segment stay.
///
/// `None`: there is none. Otherwise the backing to be destroyed, if this was the last
/// attachment of a removed segment.
///
/// The caller holds `shm_mapping_transaction(as_key)` and the VMA transaction of `space`.
fn detach_locked(space: &AddressSpace, as_key: u64, addr: u64) -> Option<Option<u64>> {
    let (object, file, lowest) = {
        let attachments = SHM_ATTACHMENTS.lock();
        let mut found: Option<(ShmObjectKey, u64, u64)> = None;
        for attachment in attachments.as_ref()?.attachments_from((as_key, addr)) {
            // Nothing of an attachment is below where it begins.
            if found.is_some_and(|(_, _, lowest)| attachment.base > lowest) {
                break;
            }
            let Some(&(at, _)) = attachment.fragments.first() else {
                continue;
            };
            if attachment.detach_address() == Some(addr)
                && found.is_none_or(|(_, _, lowest)| at < lowest)
            {
                let object = (attachment.ipc_ns, attachment.shmid);
                found = Some((object, attachment.file, at));
            }
        }
        found?
    };
    let size = SHM_SEGMENTS.lock().as_ref()?.get(&object)?.len;
    let size = size.checked_next_multiple_of(4096)?;
    // Where the segment ends if all of it is attached at `addr`.
    let limit = addr.saturating_add(size);
    (space.mapping_at(VirtAddr::new(lowest))).filter(|mapping| mapping.base.as_u64() == lowest)?;

    // What is attached there by the same `shmat`, by the key of its row.
    let mut parts = narf_lib::tcb_map::TcbChunks::new();
    {
        let attachments = SHM_ATTACHMENTS.lock();
        let there = attachments.as_ref()?.attachments_from((as_key, addr));
        for attachment in there.take_while(|attachment| attachment.base < limit.max(lowest + 1)) {
            if attachment.file == file && attachment.detach_address() == Some(addr) {
                for &(at, len) in &attachment.fragments {
                    parts.push((attachment.base, at, at + len));
                }
            }
        }
    }

    // Each mapping goes on its own, as one that is sealed stays, and that is no error.
    let mut gone = narf_lib::tcb_map::TcbChunks::<(u64, u64, u64)>::new();
    for &(key, start, end) in &parts {
        let mut at = start;
        while at < end {
            let Some(mapping) = space.mapping_at(VirtAddr::new(at)) else {
                break;
            };
            let next = mapping.base.as_u64().saturating_add(mapping.len);
            if mapping.base.as_u64() != at || next <= at {
                break;
            }
            let goes = at == lowest || (at > lowest && next <= limit);
            if goes
                && !handler_sys_mseal::range_is_sealed(space.identity(), at, mapping.len)
                && super::handler_sys_munmap::munmap_current_locked(
                    space,
                    VirtAddr::new(at),
                    mapping.len,
                )
                .is_ok()
            {
                match gone.last_mut().filter(|last| last.0 == key && last.2 == at) {
                    Some(last) => last.2 = next,
                    None => gone.push((key, at, next)),
                }
            }
            at = next;
        }
    }
    let mut closed = 0u64;
    {
        let mut attachments = SHM_ATTACHMENTS.lock();
        let map = attachments.as_mut()?;
        for &(key, start, end) in &gone {
            let Some(entries) = map.get_mut(&(as_key, key)) else {
                continue;
            };
            entries.retain_mut(|attachment| {
                let is_it = attachment.file == file && attachment.detach_address() == Some(addr);
                if is_it {
                    shm_punch_fragments(&mut attachment.fragments, start, end);
                }
                let stays = !attachment.fragments.is_empty();
                closed += u64::from(!stays);
                stays
            });
            if entries.is_empty() {
                map.remove(&(as_key, key));
            }
        }
    }

    if gone.is_empty() {
        // All of it is sealed, and `ksys_shmdt` does not tell.
        return Some(None);
    }
    // `shm_close`, for which each mapping that goes is an operation on the segment.
    let caller = current_task_id();
    let mut segments = SHM_SEGMENTS.lock();
    let map = segments.as_mut()?;
    let Some(seg) = map.get_mut(&object) else {
        return Some(None);
    };
    seg.nattch = seg.nattch.saturating_sub(closed);
    seg.lpid = task_to_pid_raw(caller).unwrap_or(caller);
    seg.dtime = shm_now_seconds();
    // The last detach destroys a removed segment, and - under `shm_rmid_forced` - an
    // unremoved one too.
    if seg.nattch == 0 && (seg.removed || shm_forced_rmid(object.0)) {
        Some(shm_rmid(map, &object).map(|seg| seg.handle))
    } else {
        Some(None)
    }
}
