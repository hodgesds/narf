// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Opportunistic suspend: Linux `CONFIG_PM_AUTOSLEEP` +
//! `CONFIG_PM_WAKELOCKS` (`kernel/power/autosleep.c`,
//! `kernel/power/wakelock.c`), surfaced as `/sys/power/autosleep`,
//! `/sys/power/wake_lock`, and `/sys/power/wake_unlock` (#4084).
//!
//! Default is `off`, as in Linux: nothing suspends opportunistically
//! until userspace (Android-style power HAL, a kiosk policy) writes
//! a state. While a state is set, an attempt is made whenever the
//! blockers may have cleared — the autosleep store itself and every
//! `wake_unlock` — and the attempt only requests sleep through
//! [`crate::sleep_request`] when no wake lock is held and no wakeup
//! event is in progress (`pm_get_wakeup_count` settled). The cap
//! discipline is unchanged: this module requests, the policy
//! service executes.
//!
//! Re-entry: the suspend cores call [`on_resume`] after a
//! successful transition; it re-requests only when the wakeup
//! count is unchanged and settled (Linux `try_to_suspend`), so a
//! real wakeup event stops the loop. Interaction with the
//! lid/button policy (#750): default-off keeps it inert until
//! userspace opts in, exactly as Linux ships it (#4084).

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, AtomicU8, Ordering};

use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_arena::{TcbString, TcbVec};

use crate::sleep_request::{request_sleep, SleepState};

/// The autosleep state (`autosleep_state` in Linux, restricted to
/// the states this kernel implements: `standby`/S1 has no platform
/// path, so it is neither offered nor accepted, as with
/// `/sys/power/state`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Autosleep {
    Off,
    Freeze,
    Mem,
    Disk,
}

impl Autosleep {
    pub fn label(self) -> &'static str {
        match self {
            Autosleep::Off => "off",
            Autosleep::Freeze => "freeze",
            Autosleep::Mem => "mem",
            Autosleep::Disk => "disk",
        }
    }

    pub fn parse(token: &str) -> Option<Autosleep> {
        match token {
            "off" => Some(Autosleep::Off),
            "freeze" => Some(Autosleep::Freeze),
            "mem" => Some(Autosleep::Mem),
            "disk" => Some(Autosleep::Disk),
            _ => None,
        }
    }

    /// Whether the state can be written: `freeze` and `mem` while they can
    /// be entered. `disk` always, as Linux's `pm_autosleep_set_state` takes
    /// it (its attempts fail without hibernation).
    pub fn supported(self) -> bool {
        match self {
            Autosleep::Off | Autosleep::Disk => true,
            Autosleep::Freeze => SleepState::Freeze.supported(),
            Autosleep::Mem => SleepState::Mem.supported(),
        }
    }

    fn target(self) -> Option<SleepState> {
        match self {
            Autosleep::Off => None,
            Autosleep::Freeze => Some(SleepState::Freeze),
            Autosleep::Mem => Some(SleepState::Mem),
            Autosleep::Disk => Some(SleepState::Disk),
        }
    }
}

static STATE: AtomicU8 = AtomicU8::new(0);

pub fn state() -> Autosleep {
    match STATE.load(Ordering::Acquire) {
        1 => Autosleep::Freeze,
        2 => Autosleep::Mem,
        3 => Autosleep::Disk,
        _ => Autosleep::Off,
    }
}

/// Set the autosleep state and attempt an opportunistic suspend
/// (Linux `autosleep_store` queues the autosleep work at once).
/// Unsupported states are refused and leave the state unchanged.
pub fn set_state(next: Autosleep) -> Result<(), ()> {
    if !next.supported() {
        return Err(());
    }
    STATE.store(
        match next {
            Autosleep::Off => 0,
            Autosleep::Freeze => 1,
            Autosleep::Mem => 2,
            Autosleep::Disk => 3,
        },
        Ordering::Release,
    );
    attempt();
    Ok(())
}

/// One held wake lock. `expires_ns == 0` means held until unlocked
/// (Linux `pm_wake_lock` without a timeout).
#[derive(Clone, Debug)]
struct WakeLock {
    name: TcbString,
    expires_ns: u64,
}

static LOCKS: IrqSafeSpinLock<TcbVec<WakeLock>> = IrqSafeSpinLock::new(TcbVec::new());

fn purge_expired(locks: &mut TcbVec<WakeLock>, now_ns: u64) {
    locks.retain(|l| l.expires_ns == 0 || l.expires_ns > now_ns);
}

/// Wake-lock names are single tokens (Linux splits the write on
/// whitespace: `name [timeout_ms]`). Bounded, printable, no path
/// separators — the name is only ever compared and listed.
fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b':'))
}

/// Acquire (or refresh) the named wake lock, optionally expiring
/// after `timeout_ms` (Linux `pm_wake_lock(name, timeout)`).
pub fn wake_lock(name: &str, timeout_ms: Option<u64>) -> Result<(), ()> {
    if !valid_name(name) {
        return Err(());
    }
    let now = narf_time::monotonic_ns();
    let expires_ns = timeout_ms.map_or(0, |ms| now.saturating_add(ms.saturating_mul(1_000_000)));
    let mut locks = LOCKS.lock();
    purge_expired(&mut locks, now);
    match locks.iter_mut().find(|l| l.name.as_str() == name) {
        Some(existing) => existing.expires_ns = expires_ns,
        None => locks.push(WakeLock {
            name: TcbString::copy_from_str(name),
            expires_ns,
        }),
    }
    Ok(())
}

/// Release the named wake lock (Linux `pm_wake_unlock`): unknown
/// names are an error, and a successful release is an
/// opportunistic-suspend attempt point.
pub fn wake_unlock(name: &str) -> Result<(), ()> {
    if !valid_name(name) {
        return Err(());
    }
    let now = narf_time::monotonic_ns();
    {
        let mut locks = LOCKS.lock();
        purge_expired(&mut locks, now);
        let before = locks.len();
        locks.retain(|l| l.name.as_str() != name);
        if locks.len() == before {
            return Err(());
        }
    }
    attempt();
    Ok(())
}

/// Names of currently held (unexpired) wake locks, in acquisition
/// order — the `wake_lock_show` / `wake_unlock_show` list.
pub fn active_locks() -> Vec<String> {
    let now = narf_time::monotonic_ns();
    let mut locks = LOCKS.lock();
    purge_expired(&mut locks, now);
    locks
        .iter()
        .map(|l| String::from(l.name.as_str()))
        .collect()
}

/// The opportunistic decision, pure for the smokes: suspend only
/// with a state set, no wake lock held, and no wakeup event in
/// progress (the wakeup-count condition Linux's autosleep loop
/// re-checks before every entry).
pub fn should_suspend(state: Autosleep, locks_held: usize, wakeup_settled: bool) -> bool {
    state != Autosleep::Off && locks_held == 0 && wakeup_settled
}

/// Attempt an opportunistic suspend now. A refused/unavailable
/// request (no policy hook yet, state unsupported) is dropped, as
/// Linux's loop simply retries on the next wakeup.
/// Wakeup count saved before the last autosleep entry
/// (`pm_save_wakeup_count`), compared on resume.
static SAVED_COUNT: AtomicU64 = AtomicU64::new(0);
static SAVED_ARMED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

pub fn attempt() {
    let current = state();
    let Some(target) = current.target() else {
        return;
    };
    let (count, settled) = narf_bus::wakeup_count::pm_get_wakeup_count();
    if should_suspend(current, active_locks().len(), settled) {
        SAVED_COUNT.store(u64::from(count), Ordering::Release);
        SAVED_ARMED.store(true, Ordering::Release);
        let _ = request_sleep(target);
    }
}

/// Resume re-entry point (#4084): called by the suspend cores
/// after a successful transition returns. Re-enters only under
/// [`reentry_allowed`] — a wakeup event that changed the count
/// stops the loop until the next store/unlock, as Linux's
/// autosleep thread does. Requests queue through the policy
/// service; nothing executes inline here.
pub fn on_resume() {
    if !SAVED_ARMED.swap(false, Ordering::AcqRel) {
        return;
    }
    let current = state();
    let (count, settled) = narf_bus::wakeup_count::pm_get_wakeup_count();
    if reentry_allowed(
        current,
        active_locks().len(),
        SAVED_COUNT.load(Ordering::Acquire),
        u64::from(count),
        settled,
    ) {
        attempt();
    }
}

/// The autosleep loop's re-entry decision after a wakeup, pure
/// for the smokes (Linux `autosleep.c::try_to_suspend`): re-enter
/// only when a state is set, no wake lock is held, the wakeup
/// count is settled, and it has not changed since the count
/// saved before the previous entry — a changed count means a
/// wakeup event arrived that userspace has not yet consumed, so
/// the loop must not immediately re-suspend over it.
pub fn reentry_allowed(
    state: Autosleep,
    locks_held: usize,
    count_saved: u64,
    count_now: u64,
    wakeup_settled: bool,
) -> bool {
    should_suspend(state, locks_held, wakeup_settled) && count_saved == count_now
}

#[cfg(test)]
mod lanef_autosleep_reentry_tests {
    use super::*;

    #[test]
    fn reentry_needs_unchanged_settled_count() {
        assert!(reentry_allowed(Autosleep::Mem, 0, 7, 7, true));
        assert!(!reentry_allowed(Autosleep::Mem, 0, 7, 8, true));
        assert!(!reentry_allowed(Autosleep::Mem, 0, 7, 7, false));
        assert!(!reentry_allowed(Autosleep::Mem, 1, 7, 7, true));
        assert!(!reentry_allowed(Autosleep::Off, 0, 7, 7, true));
    }
}

/// Expiry attempt point: purge timed wake locks whose deadline
/// passed and, if that cleared the last blocker, attempt an
/// opportunistic suspend. Called by the sleep-pump / timer path
/// and from every other attempt point, so a timed lock expiring
/// re-enters the loop without needing an unlock write (Linux
/// `pm_wake_lock` timeout expiry wakes the autosleep thread).
/// Returns whether any lock expired.
pub fn poll_wake_lock_expiry() -> bool {
    let now = narf_time::monotonic_ns();
    let expired = {
        let mut locks = LOCKS.lock();
        let before = locks.len();
        purge_expired(&mut locks, now);
        locks.len() != before
    };
    if expired {
        attempt();
    }
    expired
}

/// Earliest pending timed-lock deadline, for arming a retry
/// timer instead of polling.
pub fn next_expiry_deadline() -> Option<u64> {
    let locks = LOCKS.lock();
    next_wake_lock_expiry(locks.iter().map(|l| &l.expires_ns))
}

/// Wake-lock expiry decision, pure for the autosleep loop
/// (#4084): a lock with no expiry (`expires_ns == 0`, Linux
/// `pm_wake_lock` without timeout) never expires on its own;
/// a timed lock expires at its deadline, not after it, so
/// the loop's re-entry check and `active_locks` agree on the
/// boundary instant.
pub fn wake_lock_expired(expires_ns: u64, now_ns: u64) -> bool {
    expires_ns != 0 && now_ns >= expires_ns
}

/// Earliest deadline among timed locks, for arming the
/// autosleep retry timer instead of polling: `None` when no
/// timed lock is held (untimed locks need an explicit
/// unlock, which is itself an attempt point).
pub fn next_wake_lock_expiry<'a>(expiries_ns: impl IntoIterator<Item = &'a u64>) -> Option<u64> {
    expiries_ns.into_iter().copied().filter(|&e| e != 0).min()
}

#[cfg(test)]
mod w2l5_wakelock_expiry_tests {
    use super::{next_wake_lock_expiry, wake_lock_expired};

    #[test]
    fn expiry_boundary_and_next() {
        assert!(!wake_lock_expired(0, u64::MAX));
        assert!(!wake_lock_expired(100, 99));
        assert!(wake_lock_expired(100, 100));
        assert_eq!(next_wake_lock_expiry([0, 300, 100].iter()), Some(100));
        assert_eq!(next_wake_lock_expiry([0, 0].iter()), None);
        assert_eq!(next_wake_lock_expiry([].iter()), None);
    }
}
