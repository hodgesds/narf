// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Linux reference (v7.1-rc5, ecd997b0189a): kernel/futex/core.c
// (`exit_robust_list`, `compat_exit_robust_list`, `handle_futex_death`,
// `futex_cleanup`), include/uapi/linux/futex.h.

//! Robust futexes: a thread registers the list of locks it holds
//! (`set_robust_list`), and the kernel marks them when the thread exits or
//! replaces its program, so that the next one to take such a lock gets
//! EOWNERDEAD and not a lock nobody will ever release.

use crate::handlers::{
    cmpxchg_user_u32, copy_from_user, futex_bump_counter_key, futex_wake_waiters_key,
    get_futex_key, linux_tid_for_task,
};
use alloc::collections::BTreeMap;
use narf_lib::sync::IrqSafeSpinLock;

/// `sizeof(struct robust_list_head)` on a 64-bit ABI: `struct robust_list
/// *list` + `long futex_offset` + `struct robust_list *list_op_pending`
/// (`include/uapi/linux/futex.h`).
pub(crate) const ROBUST_LIST_HEAD_SIZE: u64 = 24;
/// `sizeof(struct compat_robust_list_head)`: three 32-bit words. The i386
/// `set_robust_list` (311, `compat_sys_set_robust_list`) accepts only this,
/// and the length recorded with the head is how the exit-time walk knows to
/// read the list with 32-bit pointers (`compat_exit_robust_list`).
pub(crate) const COMPAT_ROBUST_LIST_HEAD_SIZE: u64 = 12;

const FUTEX_WAITERS: u32 = 0x8000_0000;
const FUTEX_OWNER_DIED: u32 = 0x4000_0000;
const FUTEX_TID_MASK: u32 = 0x3fff_ffff;
/// Bounds a list that userspace made circular.
const ROBUST_LIST_LIMIT: usize = 2048;

/// `task_struct::robust_list`, by TaskId: the address of the list head, and the
/// length it was registered with, which tells the two layouts apart.
static HEADS: IrqSafeSpinLock<BTreeMap<u64, (u64, u64)>> = IrqSafeSpinLock::new(BTreeMap::new());

pub(crate) fn register(task: u64, head: u64, len: u64) {
    HEADS.lock().insert(task, (head, len));
}

/// The head `task` registered, 0 for none.
pub(crate) fn head_of(task: u64) -> u64 {
    HEADS.lock().get(&task).map_or(0, |&(head, _)| head)
}

pub(crate) fn forget(task: u64) {
    HEADS.lock().remove(&task);
}

#[doc(hidden)]
pub(crate) fn __test_is_registered(task: u64) -> bool {
    HEADS.lock().contains_key(&task)
}

/// An entry as a list pointer has it: its address, and whether its futex is a
/// PI one, which bit 0 says (`fetch_robust_entry`).
#[derive(Clone, Copy, PartialEq, Eq)]
struct Entry {
    at: u64,
    pi: bool,
}

/// Reads a list in user memory. Every address comes from userspace and may be
/// anything: a read that faults ends the walk.
struct Reader {
    /// `struct compat_robust_list_head`, with 32-bit pointers and offset.
    compat: bool,
    futex_offset: i64,
}

impl Reader {
    fn word_size(&self) -> u64 {
        if self.compat {
            4
        } else {
            8
        }
    }

    fn word(&self, at: u64) -> Option<u64> {
        let mut bytes = [0u8; 8];
        let word = &mut bytes[..self.word_size() as usize];
        // SAFETY: the task's own trap context, its address space active; the
        // guarded copy validates the range and reports a fault.
        unsafe { copy_from_user(word, at) }.ok()?;
        Some(u64::from_le_bytes(bytes))
    }

    fn entry(&self, at: u64) -> Option<Entry> {
        let word = self.word(at)?;
        Some(Entry {
            at: word & !1,
            pi: word & 1 != 0,
        })
    }

    /// The address of the futex word in the lock that has `entry`.
    fn futex(&self, entry: Entry) -> u64 {
        let at = entry.at.wrapping_add_signed(self.futex_offset);
        if self.compat {
            u64::from(at as u32)
        } else {
            at
        }
    }
}

/// `futex_cleanup`: go through the list of `task`, the current task, which is
/// about to leave its address space, and forget it. Task context.
pub(crate) fn exit(task: u64) {
    let Some((head, len)) = HEADS.lock().remove(&task) else {
        return;
    };
    if head != 0 {
        // Any sign of a problem with the list ends the walk silently.
        let _ = walk(head, len == COMPAT_ROBUST_LIST_HEAD_SIZE, task);
    }
}

/// `exit_robust_list` for `struct robust_list_head { list, futex_offset,
/// list_op_pending }` at `head`.
fn walk(head: u64, compat: bool, task: u64) -> Option<()> {
    let mut list = Reader {
        compat,
        futex_offset: 0,
    };
    let size = list.word_size();
    let mut entry = list.entry(head)?;
    let offset = list.word(head.wrapping_add(size))?;
    list.futex_offset = match compat {
        true => i64::from(offset as u32 as i32),
        false => offset as i64,
    };
    // A lock that the thread was taking or releasing. It may be on the list.
    let pending = list.entry(head.wrapping_add(2 * size))?;
    // What the thread stored in its locks: `task_pid_vnr`, its `gettid()`.
    let tid = linux_tid_for_task(task) as u32;

    let mut left = ROBUST_LIST_LIMIT;
    while entry.at != head {
        // Before the lock is marked: whoever takes it then may free it.
        let next = list.entry(entry.at);
        if entry.at != pending.at {
            handle_death(list.futex(entry), tid, entry.pi, false)?;
        }
        entry = next?;
        left -= 1;
        if left == 0 {
            break;
        }
    }
    if pending.at != 0 {
        handle_death(list.futex(pending), tid, pending.pi, true)?;
    }
    Some(())
}

/// `handle_futex_death`: if the futex at `uaddr` is held by the dying thread
/// `tid`, say so in the word and wake a waiter. `None` if the word cannot be
/// read or written.
fn handle_death(uaddr: u64, tid: u32, pi: bool, pending: bool) -> Option<()> {
    if uaddr % 4 != 0 {
        return None;
    }
    loop {
        let mut word = [0u8; 4];
        // SAFETY: as in `Reader::word`.
        unsafe { copy_from_user(&mut word, uaddr) }.ok()?;
        let word = u32::from_le_bytes(word);
        let owner = word & FUTEX_TID_MASK;
        // Killed between releasing the lock and waking a waiter, or woken to
        // take it and killed before that. Either way its waiters would sleep
        // on: pass the wake to one of them. The lock itself is in order.
        if pending && !pi && owner == 0 {
            wake(uaddr);
            return Some(());
        }
        if owner != tid {
            return Some(());
        }
        let died = (word & FUTEX_WAITERS) | FUTEX_OWNER_DIED;
        // SAFETY: as above; aligned, checked on entry.
        if unsafe { cmpxchg_user_u32(uaddr, word, died) }.ok()? != word {
            // Somebody set FUTEX_WAITERS meanwhile.
            continue;
        }
        // Linux hands a PI futex to its next waiter in `exit_pi_state_list`.
        // Here a woken waiter takes it by the word, like any other.
        if word & FUTEX_WAITERS != 0 {
            wake(uaddr);
        }
        return Some(());
    }
}

/// `futex_wake(uaddr, FLAGS_SIZE_32 | FLAGS_SHARED, 1, FUTEX_BITSET_MATCH_ANY)`.
fn wake(uaddr: u64) {
    if let Ok(key) = get_futex_key(false, uaddr) {
        futex_bump_counter_key(key);
        futex_wake_waiters_key(key, 1);
    }
}
