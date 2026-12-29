// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Linux references (v7.1-rc5, ecd997b0189a): security/keys/proc.c.

//! `/proc/keys` and `/proc/key-users`.

use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt::Write as _;

use narf_filesystem::procfs::keys::{quota_of, KeyTables};
use narf_filesystem::procfs::ProcFile;

use super::key::{
    self, possessor, Key, Kind, Need, State, CONSTRUCTING, INVALIDATED, NEVER, REVOKED, VIEW,
};
use super::process::{self, has_uid, show_gid, show_uid};
use crate::cred::Cred;
use crate::handlers::current_task_id;

/// The tables of this key service.
pub(super) struct Tables;

impl KeyTables for Tables {
    fn keys(&self) -> Arc<dyn ProcFile> {
        Arc::new(Keys(opener()))
    }

    fn key_users(&self) -> Arc<dyn ProcFile> {
        Arc::new(KeyUsers(opener()))
    }

    fn charge(&self, uid: u32, bytes: usize) -> bool {
        key::charge(uid, bytes)
    }

    fn uncharge(&self, uid: u32, bytes: usize) {
        key::uncharge(uid, bytes);
    }
}

/// `file->f_cred`: what the table shows does not change with who reads it.
struct Opener {
    cred: Arc<Cred>,
}

fn opener() -> Opener {
    let task = current_task_id();
    process::settle(task);
    Opener {
        cred: crate::cred::snapshot(task),
    }
}

impl core::fmt::Debug for Opener {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Opener").finish_non_exhaustive()
    }
}

#[derive(Debug)]
struct Keys(Opener);

impl ProcFile for Keys {
    fn read(&self) -> Vec<u8> {
        let mut out = Vec::new();
        let now = key::now();
        for key in key::all() {
            show_key(&mut out, &key, &self.0.cred, now);
        }
        out
    }
}

/// `proc_keys_show`: a line for a key that `cred` may view.
fn show_key(out: &mut Vec<u8>, key: &Arc<Key>, cred: &Cred, now: i64) {
    if !has_uid(cred, key.uid()) {
        return;
    }
    // Whether the reader possesses the key matters only if that lets it see
    // the key.
    let possessed = key.perm() & possessor(VIEW) != 0
        && process::search_cred(&process::holding(cred, key)).is_ok();
    if key.permits(possessed, cred, Need::Rights(VIEW)).is_err() {
        return;
    }
    let state = key.state();
    let flag = |set: bool, letter: char| if set { letter } else { '-' };
    let mut line = String::new();
    // Without the reference of this table.
    let users = Arc::strong_count(key) - 1;
    let _ = write!(
        line,
        "{:08x} {}{}-{}{}{}{} {:5} {:>4} {:08x} {:5} {:5} {:<9.9} ",
        key.serial,
        flag(state != State::Uninstantiated, 'I'),
        flag(key.has(REVOKED), 'R'),
        // `D`: a type of key that its module took away.
        flag(key.is_in_quota(), 'Q'),
        flag(key.has(CONSTRUCTING), 'U'),
        flag(matches!(state, State::Negative(_)), 'N'),
        flag(key.has(INVALIDATED), 'i'),
        users,
        time_left(key.expiry(), now),
        key.perm(),
        show_uid(cred, key.uid()) as i32,
        show_gid(cred, key.gid()) as i32,
        key.index.kind.name(),
    );
    out.extend_from_slice(line.as_bytes());
    describe(out, key, state);
    out.push(b'\n');
}

/// The `describe` operation of the key's type.
fn describe(out: &mut Vec<u8>, key: &Key, state: State) {
    let is_positive = state == State::Positive;
    let detail = match key.index.kind {
        _ if !is_positive => String::new(),
        Kind::Keyring => {
            let links = key.body.lock().links.len();
            match links {
                0 => String::from(": empty"),
                links => format!(": {links}"),
            }
        }
        Kind::User | Kind::Logon => format!(": {}", key.body.lock().data_len),
        Kind::Authority => match key.authority() {
            Some(auth) => {
                format!(" pid:{} ci:{}", visible_pid(auth.task), auth.callout.len())
            }
            // Revoked, and so it says nothing at all.
            None => return,
        },
    };
    if key.index.kind == Kind::Authority {
        out.extend_from_slice(b"key:");
    }
    out.extend_from_slice(&key.index.description);
    out.extend_from_slice(detail.as_bytes());
}

/// The thread that a key is being made for, as the calling task knows it.
fn visible_pid(task: u64) -> u64 {
    let tid = crate::handlers::task_to_linux_tid_raw(task);
    #[cfg(feature = "container")]
    let tid = tid.and_then(|tid| crate::pid_ns::ns_visible_inner(current_task_id(), tid));
    tid.unwrap_or(0)
}

/// How long the key still lives.
fn time_left(expiry: i64, now: i64) -> String {
    const MINUTE: i64 = 60;
    const HOUR: i64 = 60 * MINUTE;
    const DAY: i64 = 24 * HOUR;
    const WEEK: i64 = 7 * DAY;
    if expiry == NEVER {
        return String::from("perm");
    }
    match expiry.saturating_sub(now) {
        ..=0 => String::from("expd"),
        left if left < MINUTE => format!("{left}s"),
        left if left < HOUR => format!("{}m", left / MINUTE),
        left if left < DAY => format!("{}h", left / HOUR),
        left if left < WEEK => format!("{}d", left / DAY),
        left => format!("{}w", left / WEEK),
    }
}

#[derive(Debug)]
struct KeyUsers(Opener);

impl ProcFile for KeyUsers {
    /// `proc_key_users_show`.
    fn read(&self) -> Vec<u8> {
        let cred = &self.0.cred;
        let mut users = key::usage();
        if !users.iter().any(|(uid, _)| *uid == 0) {
            users.insert(0, (0, key::Usage::default()));
        }
        let mut out = String::new();
        for (uid, usage) in users.into_iter().filter(|(uid, _)| has_uid(cred, *uid)) {
            // `root_key_user` starts out with two keys that are not there, and
            // holds itself.
            let (phantom, own) = if uid == 0 { (2, 1) } else { (0, 0) };
            let (max_keys, max_bytes) = quota_of(uid);
            let keys = usage.keys + phantom;
            let _ = writeln!(
                out,
                "{:5}: {:5} {}/{} {}/{} {}/{}",
                show_uid(cred, uid),
                keys + own,
                keys,
                usage.instantiated + phantom,
                usage.quota_keys,
                max_keys,
                usage.quota_bytes,
                max_bytes,
            );
        }
        out.into_bytes()
    }
}
