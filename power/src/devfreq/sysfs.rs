// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `/sys/class/devfreq/<name>` and `devfreq/devfreq_summary` in debugfs:
//! the attribute shows and stores of Linux `drivers/devfreq/devfreq.c`
//! (`devfreq_attrs`, `governor_attrs`, `devfreq_summary_show`) and the
//! `userspace/set_freq` group of `governor_userspace.c`, byte for byte.
//!
//! A device's directory is `<parent>/devfreq/<name>` (the class glue
//! directory under its parent device) or `/sys/devices/virtual/devfreq/
//! <name>`, linked from `/sys/class/devfreq/<name>`, with `subsystem`,
//! `device` (with a parent) and `uevent`. `polling_interval` and `timer`
//! exist only while the governor supports them (`gov_attr_visible`).
//!
//! Shows read the device's state spinlock and never wait for a driver,
//! except `cur_freq` of a device with `get_cur_freq` (which Linux calls
//! from the show too). Stores that change the frequency or the governor
//! wait for the device lock and the driver through
//! [`narf_filesystem::wait_sync`]: a writer on a user task sleeps.

extern crate alloc;

use alloc::format;
use narf_lib::tcb_arena::{TcbArc, TcbWeak};
use alloc::string::String;
use alloc::sync::{Arc};
use alloc::vec::Vec;

use narf_filesystem::debugfs::{DebugDir, DebugFile};
use narf_filesystem::sysfs::{
    class_register, get_or_create_child, get_root, kobject_add_attr, kobject_add_fallible_attr,
    kobject_add_uevent_attr, kobject_add_writable_attr, kobject_emit_uevent, kobject_remove_attr,
    Kobject,
};
use narf_filesystem::uevent::UeventAction;
use narf_filesystem::{wait_sync, FsError};

use super::governors::{userspace_freq, userspace_set_freq};
use super::{
    devices, governors, Devfreq, DevfreqTimer, GovernorData, PassiveParent,
    DEVFREQ_GOV_ATTR_POLLING_INTERVAL, DEVFREQ_GOV_ATTR_TIMER, DEVFREQ_GOV_FLAG_IMMUTABLE,
    DEVFREQ_GOV_PASSIVE, DEVFREQ_NAME_LEN,
};

/// `PAGE_SIZE`: a sysfs show's buffer.
const PAGE_SIZE: usize = 4096;

/// A registered device's sysfs nodes.
pub(super) struct Node {
    pub(super) kobj: Arc<Kobject>,
    /// The directory `kobj` is a child of.
    holder: Arc<Kobject>,
    /// The parent device's node, which holds the `devfreq` glue directory.
    parent: Option<Arc<Kobject>>,
}

/// `class_create("devfreq")` and the `devfreq_summary` debugfs file.
pub(super) fn init() {
    class_register("devfreq");
    if let Some(dir) = DebugDir::root().dir("devfreq") {
        dir.ensure_file("devfreq_summary", || {
            DebugFile::show(0o444, |s: &mut String| {
                summary(s);
                Ok(())
            })
        });
    }
}

fn comps(path: &str) -> Vec<&str> {
    let mut v: Vec<&str> = path.split('/').filter(|c| !c.is_empty()).collect();
    if v.first() == Some(&"sys") {
        v.remove(0);
    }
    v
}

/// The relative symlink sysfs makes in `from_dir` to `to`
/// (`kernfs_get_target_path`): up to the deepest ancestor of `from_dir`
/// that also holds `to`, then down.
pub(super) fn rel_link(from_dir: &str, to: &str) -> String {
    let f = comps(from_dir);
    let t = comps(to);
    let tp = &t[..t.len().saturating_sub(1)];
    let mut common = 0;
    while common < f.len() && common < tp.len() && f[common] == tp[common] {
        common += 1;
    }
    let mut s = "../".repeat(f.len() - common);
    s.push_str(&t[common..].join("/"));
    s
}

/// `device_register(&devfreq->dev)` for the class device.
pub(super) fn add(df: &TcbArc<Devfreq>, parent: Option<&Arc<Kobject>>) -> Node {
    let class = class_register("devfreq");
    let holder = match parent {
        Some(p) => get_or_create_child(p, "devfreq"),
        None => {
            let devices = get_or_create_child(&get_root(), "devices");
            let virt = get_or_create_child(&devices, "virtual");
            get_or_create_child(&virt, "devfreq")
        }
    };
    let kobj = get_or_create_child(&holder, df.name());
    kobject_add_uevent_attr(&kobj, String::new());
    let path = kobj.path();
    kobj.add_symlink("subsystem", rel_link(&path, &class.path()));
    if let Some(p) = parent {
        kobj.add_symlink("device", rel_link(&path, &p.path()));
    }
    class.add_symlink(df.name(), rel_link(&class.path(), &path));
    add_attrs(df, &kobj);
    kobject_emit_uevent(&kobj, UeventAction::Add);
    Node {
        kobj,
        holder,
        parent: parent.cloned(),
    }
}

/// `device_unregister`: the uevent, the class link, the directory, and
/// the glue directory once empty (`cleanup_glue_dir`).
pub(super) fn remove(node: Node) {
    kobject_emit_uevent(&node.kobj, UeventAction::Remove);
    class_register("devfreq").remove_symlink(node.kobj.name());
    node.holder.remove_child(node.kobj.name());
    if let Some(p) = node.parent {
        if node.holder.child_names().is_empty() {
            p.remove_child("devfreq");
        }
    }
}

fn with<T>(
    w: &TcbWeak<Devfreq>,
    f: impl FnOnce(&TcbArc<Devfreq>) -> Result<T, FsError>,
) -> Result<T, FsError> {
    let df = w.upgrade().ok_or(FsError::NoDevice)?;
    f(&df)
}

/// A writable attribute whose show can fail.
fn add_rw<S, T>(kobj: &Kobject, name: &'static str, show: S, store: T)
where
    S: Fn() -> Result<String, FsError> + Send + Sync + 'static,
    T: Fn(&[u8]) -> Result<(), FsError> + Send + Sync + 'static,
{
    kobject_add_writable_attr(kobj, name, String::new, store);
    kobject_add_fallible_attr(kobj, name, show);
}

/// `devfreq_attrs`.
fn add_attrs(df: &TcbArc<Devfreq>, k: &Kobject) {
    let w = TcbArc::downgrade(df);
    // `name_show`.
    let name = format!("{}\n", df.name());
    kobject_add_attr(k, "name", move || name.clone());
    // `governor_show` / `governor_store`.
    let (ws, wt) = (w.clone(), w.clone());
    add_rw(
        k,
        "governor",
        move || {
            with(&ws, |df| {
                df.governor_name()
                    .map(|n| format!("{n}\n"))
                    .ok_or(FsError::InvalidData)
            })
        },
        move |buf| {
            with(&wt, |df| {
                if df.governor().is_none() {
                    return Err(FsError::InvalidData);
                }
                let word = scan_word(buf, DEVFREQ_NAME_LEN).ok_or(FsError::InvalidData)?;
                let name = core::str::from_utf8(word).map_err(|_| FsError::InvalidData)?;
                wait_sync(df.set_governor(name))
            })
        },
    );
    let wa = w.clone();
    kobject_add_fallible_attr(k, "available_governors", move || {
        with(&wa, |df| available_governors(df))
    });
    // `cur_freq_show`.
    let wc = w.clone();
    kobject_add_fallible_attr(k, "cur_freq", move || {
        with(&wc, |df| {
            // Linux calls `get_cur_freq` without the device lock.
            let read = match df.dev.get_cur_freq() {
                Some(fut) if !df.is_removed() => wait_sync(fut).ok(),
                _ => None,
            };
            Ok(format!("{}\n", read.unwrap_or_else(|| df.previous_freq())))
        })
    });
    // `available_frequencies_show`.
    let wf = w.clone();
    kobject_add_fallible_attr(k, "available_frequencies", move || {
        with(&wf, |df| {
            Ok(page_list(df.freq_table().iter().map(|f| format!("{f} "))))
        })
    });
    // `target_freq_show`.
    let wtf = w.clone();
    kobject_add_fallible_attr(k, "target_freq", move || {
        with(&wtf, |df| Ok(format!("{}\n", df.previous_freq())))
    });
    // `min_freq_show` / `min_freq_store`.
    let (ws, wt) = (w.clone(), w.clone());
    add_rw(
        k,
        "min_freq",
        move || with(&ws, |df| Ok(format!("{}\n", df.get_freq_range().0))),
        move |buf| {
            with(&wt, |df| {
                if df.regs.lock().user_min.is_none() {
                    return Err(FsError::WouldBlock);
                }
                let v = scan_ulong(buf).ok_or(FsError::InvalidData)?;
                wait_sync(df.set_user_min_freq(v))
            })
        },
    );
    // `max_freq_show` / `max_freq_store`.
    let (ws, wt) = (w.clone(), w.clone());
    add_rw(
        k,
        "max_freq",
        move || with(&ws, |df| Ok(format!("{}\n", df.get_freq_range().1))),
        move |buf| {
            with(&wt, |df| {
                if df.regs.lock().user_max.is_none() {
                    return Err(FsError::InvalidData);
                }
                let v = scan_ulong(buf).ok_or(FsError::InvalidData)?;
                wait_sync(df.set_user_max_freq(v))
            })
        },
    );
    // `trans_stat_show` / `trans_stat_store`.
    let (ws, wt) = (w.clone(), w);
    add_rw(
        k,
        "trans_stat",
        move || with(&ws, |df| trans_stat(df)),
        move |buf| with(&wt, |df| trans_stat_reset(df, buf)),
    );
}

/// `sysfs_update_group(&devfreq->dev.kobj, &gov_attr_group)`.
pub(super) fn update_gov_attrs(df: &TcbArc<Devfreq>) {
    let Some(k) = df.kobject() else {
        return;
    };
    let attrs = df.governor().map_or(0, |g| g.attrs());
    if attrs & DEVFREQ_GOV_ATTR_POLLING_INTERVAL != 0 {
        if !k.has_attr("polling_interval") {
            let (ws, wt) = (TcbArc::downgrade(df), TcbArc::downgrade(df));
            add_rw(
                &k,
                "polling_interval",
                move || {
                    with(&ws, |df| {
                        let st = df.state.lock();
                        match &st.governor {
                            Some(g) if g.attrs() & DEVFREQ_GOV_ATTR_POLLING_INTERVAL != 0 => {
                                // `"%d\n"` of an unsigned int.
                                Ok(format!("{}\n", st.polling_ms as i32))
                            }
                            _ => Err(FsError::InvalidData),
                        }
                    })
                },
                move |buf| {
                    with(&wt, |df| {
                        let v = scan_ulong(buf).ok_or(FsError::InvalidData)?;
                        wait_sync(df.set_polling_interval(v as u32))
                    })
                },
            );
        }
    } else {
        kobject_remove_attr(&k, "polling_interval");
    }
    if attrs & DEVFREQ_GOV_ATTR_TIMER != 0 {
        if !k.has_attr("timer") {
            let (ws, wt) = (TcbArc::downgrade(df), TcbArc::downgrade(df));
            add_rw(
                &k,
                "timer",
                move || {
                    with(&ws, |df| {
                        let st = df.state.lock();
                        match &st.governor {
                            Some(g) if g.attrs() & DEVFREQ_GOV_ATTR_TIMER != 0 => {
                                Ok(format!("{}\n", st.timer.name()))
                            }
                            _ => Err(FsError::InvalidData),
                        }
                    })
                },
                move |buf| {
                    with(&wt, |df| {
                        let word = scan_word(buf, DEVFREQ_NAME_LEN).ok_or(FsError::InvalidData)?;
                        let Some(timer) = DevfreqTimer::ALL
                            .into_iter()
                            .find(|t| name_bytes_eq(t.name().as_bytes(), word))
                        else {
                            return Err(FsError::InvalidData);
                        };
                        wait_sync(df.set_timer(timer))
                    })
                },
            );
        }
    } else {
        kobject_remove_attr(&k, "timer");
    }
}

/// `userspace_init`'s `sysfs_create_group`: `userspace/set_freq`.
pub(super) fn add_userspace(df: &TcbArc<Devfreq>) {
    let Some(k) = df.kobject() else {
        return;
    };
    let dir = get_or_create_child(&k, super::DEVFREQ_GOV_USERSPACE);
    let (ws, wt) = (TcbArc::downgrade(df), TcbArc::downgrade(df));
    add_rw(
        &dir,
        "set_freq",
        move || {
            with(&ws, |df| {
                Ok(match userspace_freq(df)? {
                    Some(f) => format!("{f}\n"),
                    None => String::from("undefined\n"),
                })
            })
        },
        move |buf| {
            with(&wt, |df| {
                let f = kstrtoul0(buf)?;
                wait_sync(userspace_set_freq(df, f))
            })
        },
    );
}

/// `userspace_exit`'s `sysfs_remove_group`.
pub(super) fn remove_userspace(df: &TcbArc<Devfreq>) {
    if let Some(k) = df.kobject() {
        k.remove_child(super::DEVFREQ_GOV_USERSPACE);
    }
}

/// `"%s "` items into a page with the trailing space replaced by `\n`
/// (`available_frequencies_show`, `available_governors_show`): each item
/// gets at most `PAGE_SIZE - count - 2` bytes, terminator included.
fn page_list(items: impl Iterator<Item = String>) -> String {
    let mut s = String::new();
    for item in items {
        let room = (PAGE_SIZE - s.len() - 2).saturating_sub(1);
        s.push_str(&item[..item.len().min(room)]);
    }
    s.pop();
    s.push('\n');
    s
}

/// `available_governors_show`: an immutable governor shows only itself
/// (in a `DEVFREQ_NAME_LEN` buffer); otherwise every mutable governor.
fn available_governors(df: &Devfreq) -> Result<String, FsError> {
    let cur = df.governor().ok_or(FsError::InvalidData)?;
    if cur.flags() & DEVFREQ_GOV_FLAG_IMMUTABLE != 0 {
        let item = format!("{} ", cur.name());
        let mut s = String::from(&item[..item.len().min(DEVFREQ_NAME_LEN - 1)]);
        s.pop();
        s.push('\n');
        return Ok(s);
    }
    Ok(page_list(
        governors()
            .into_iter()
            .filter(|g| g.flags() & DEVFREQ_GOV_FLAG_IMMUTABLE == 0)
            .map(|g| format!("{} ", g.name())),
    ))
}

/// Text capped at `PAGE_SIZE - 1` bytes, as `sysfs_emit_at` leaves it.
#[derive(Default)]
struct Page {
    s: String,
}

impl Page {
    fn emit(&mut self, t: &str) {
        let room = (PAGE_SIZE - 1).saturating_sub(self.s.len());
        self.s.push_str(&t[..t.len().min(room)]);
    }

    fn full(&self) -> bool {
        self.s.len() >= PAGE_SIZE - 1
    }
}

/// `jiffies64_to_msecs`.
fn jiffies_to_msecs(j: u64) -> u64 {
    narf_time::timer::jiffies_to_ns(j) / 1_000_000
}

/// `trans_stat_show`: the transition table, `*` on the current level,
/// time in each level in ms. Refreshes the statistics first unless
/// polling has stopped (a failed refresh reads as empty); a table that
/// does not fit a page is cut at `PAGE_SIZE - 1` in the header and is
/// `-EFBIG` in the body.
pub(super) fn trans_stat(df: &Devfreq) -> Result<String, FsError> {
    let max = df.max_state();
    if max == 0 {
        return Ok(String::from("Not Supported.\n"));
    }
    let (prev, stats) = {
        let mut st = df.state.lock();
        if !st.stop_polling {
            let p = st.previous_freq;
            if df.update_status_of(&mut st, p).is_err() {
                return Ok(String::new());
            }
        }
        (st.previous_freq, st.stats.clone())
    };
    let table = df.freq_table();
    let mut b = Page::default();
    b.emit("     From  :   To\n");
    b.emit("           :");
    for f in table {
        if b.full() {
            break;
        }
        b.emit(&format!("{f:10}"));
    }
    if b.full() {
        return Ok(b.s);
    }
    b.emit("   time(ms)\n");
    for (i, &f) in table.iter().enumerate() {
        if b.full() {
            break;
        }
        b.emit(if f == prev { "*" } else { " " });
        if b.full() {
            break;
        }
        b.emit(&format!("{f:10}:"));
        for j in 0..max {
            if b.full() {
                break;
            }
            b.emit(&format!("{:10}", stats.trans_table[i * max + j]));
        }
        if b.full() {
            break;
        }
        b.emit(&format!(
            "{:10}\n",
            jiffies_to_msecs(stats.time_in_state[i])
        ));
    }
    if !b.full() {
        b.emit(&format!("Total transition : {}\n", stats.total_trans));
    }
    if b.full() {
        return Err(FsError::FileTooLarge);
    }
    Ok(b.s)
}

/// `trans_stat_store`: `0` clears the statistics; anything else is
/// `-EINVAL` (any write is accepted while there is no table).
pub(super) fn trans_stat_reset(df: &Devfreq, buf: &[u8]) -> Result<(), FsError> {
    if df.max_state() == 0 {
        return Ok(());
    }
    match kstrtoint10(buf) {
        Ok(0) => {}
        _ => return Err(FsError::InvalidData),
    }
    let mut st = df.state.lock();
    st.stats.time_in_state.iter_mut().for_each(|t| *t = 0);
    st.stats.trans_table.iter_mut().for_each(|t| *t = 0);
    st.stats.total_trans = 0;
    st.stats.last_update = narf_time::timer::jiffies();
    Ok(())
}

/// `devfreq_summary_show`: one row per device, oldest first.
pub(super) fn summary(s: &mut String) {
    s.push_str(&format!(
        "{:<30} {:<30} {:<15} {:<10} {:>10} {:>12} {:>12} {:>12}\n",
        "dev",
        "parent_dev",
        "governor",
        "timer",
        "polling_ms",
        "cur_freq_Hz",
        "min_freq_Hz",
        "max_freq_Hz"
    ));
    s.push_str(&format!(
        "{:>30} {:>30} {:>15} {:>10} {:>10} {:>12} {:>12} {:>12}\n",
        "------------------------------",
        "------------------------------",
        "---------------",
        "----------",
        "----------",
        "------------",
        "------------",
        "------------"
    ));
    for df in devices() {
        let (gov, cur, min, max, timer, polling) = {
            let st = df.state.lock();
            let (min, max) = df.freq_range_of(&st);
            let gov = st.governor.clone();
            let polling = match &gov {
                Some(g) if g.attrs() & DEVFREQ_GOV_ATTR_POLLING_INTERVAL != 0 => st.polling_ms,
                _ => 0,
            };
            (gov, st.previous_freq, min, max, st.timer, polling)
        };
        // Linux dereferences the governor; a device left without one by
        // `devfreq_remove_governor` reads "null" here.
        let gov_name = gov.as_ref().map_or("null", |g| g.name());
        let parent = match df.data() {
            GovernorData::Passive(p) if super::name_eq(gov_name, DEVFREQ_GOV_PASSIVE) => {
                match &p.parent {
                    PassiveParent::Devfreq(parent) => String::from(parent.name()),
                    PassiveParent::Cpufreq => String::from("null"),
                }
            }
            _ => String::from("null"),
        };
        s.push_str(&format!(
            "{:<30} {:<30} {:<15} {:<10} {:>10} {:>12} {:>12} {:>12}\n",
            df.name(),
            parent,
            gov_name,
            if polling != 0 { timer.name() } else { "null" },
            polling as i32,
            cur as i64,
            min as i64,
            max as i64
        ));
    }
}

/// The written bytes up to the string's end (sysfs NUL-terminates).
fn cstr(buf: &[u8]) -> &[u8] {
    match buf.iter().position(|&b| b == 0) {
        Some(n) => &buf[..n],
        None => buf,
    }
}

/// `isspace`.
const fn is_space(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r')
}

/// `vsscanf(buf, "%lu")` (also `%u` before truncation): leading white
/// space, then decimal digits, wrapping like `simple_strntoull`. `None`
/// when nothing matched (no digit first).
pub(super) fn scan_ulong(buf: &[u8]) -> Option<u64> {
    let s = cstr(buf);
    if s.is_empty() {
        return None;
    }
    let mut i = 0;
    while i < s.len() && is_space(s[i]) {
        i += 1;
    }
    if i >= s.len() || !s[i].is_ascii_digit() {
        return None;
    }
    let mut v = 0u64;
    while i < s.len() && s[i].is_ascii_digit() {
        v = v.wrapping_mul(10).wrapping_add(u64::from(s[i] - b'0'));
        i += 1;
    }
    Some(v)
}

/// `vsscanf(buf, "%<width>s")`: `None` on an empty string; otherwise the
/// first word (possibly empty) after leading white space, at most `width`
/// bytes.
pub(super) fn scan_word(buf: &[u8], width: usize) -> Option<&[u8]> {
    let s = cstr(buf);
    if s.is_empty() {
        return None;
    }
    let mut i = 0;
    while i < s.len() && is_space(s[i]) {
        i += 1;
    }
    let start = i;
    while i < s.len() && !is_space(s[i]) && i - start < width {
        i += 1;
    }
    Some(&s[start..i])
}

/// `strncmp(a, b, DEVFREQ_NAME_LEN) == 0`.
fn name_bytes_eq(a: &[u8], b: &[u8]) -> bool {
    a[..a.len().min(DEVFREQ_NAME_LEN)] == b[..b.len().min(DEVFREQ_NAME_LEN)]
}

/// `_parse_integer`: digits of `base` from the start, the count and
/// whether the value overflowed.
fn parse_integer(s: &[u8], base: u32) -> (usize, u64, bool) {
    let mut v = 0u64;
    let mut overflow = false;
    let mut n = 0;
    for &c in s {
        let d = match c {
            b'0'..=b'9' => u32::from(c - b'0'),
            b'a'..=b'f' => u32::from(c - b'a') + 10,
            b'A'..=b'F' => u32::from(c - b'A') + 10,
            _ => break,
        };
        if d >= base {
            break;
        }
        match v
            .checked_mul(u64::from(base))
            .and_then(|x| x.checked_add(u64::from(d)))
        {
            Some(x) => v = x,
            None => {
                overflow = true;
                v = v.wrapping_mul(u64::from(base)).wrapping_add(u64::from(d));
            }
        }
        n += 1;
    }
    (n, v, overflow)
}

/// `_kstrtoull`: radix prefix (base 0 / 16), digits, one optional
/// newline, end. `-ERANGE` on overflow, `-EINVAL` otherwise.
fn kstrtoull_raw(s: &[u8], mut base: u32) -> Result<u64, FsError> {
    let mut s = s;
    // `_parse_integer_fixup_radix`.
    if base == 0 {
        base = if s.first() == Some(&b'0') {
            if s.get(1).is_some_and(|c| c.eq_ignore_ascii_case(&b'x'))
                && s.get(2).is_some_and(u8::is_ascii_hexdigit)
            {
                16
            } else {
                8
            }
        } else {
            10
        };
    }
    if base == 16
        && s.first() == Some(&b'0')
        && s.get(1).is_some_and(|c| c.eq_ignore_ascii_case(&b'x'))
    {
        s = &s[2..];
    }
    let (n, v, overflow) = parse_integer(s, base);
    if overflow {
        return Err(FsError::OutOfRange);
    }
    if n == 0 {
        return Err(FsError::InvalidData);
    }
    let mut rest = &s[n..];
    if rest.first() == Some(&b'\n') {
        rest = &rest[1..];
    }
    if !rest.is_empty() {
        return Err(FsError::InvalidData);
    }
    Ok(v)
}

/// `kstrtoul(buf, 0, ...)`: an optional `+`, then [`kstrtoull_raw`].
pub(super) fn kstrtoul0(buf: &[u8]) -> Result<u64, FsError> {
    let s = cstr(buf);
    let s = s.strip_prefix(b"+").unwrap_or(s);
    kstrtoull_raw(s, 0)
}

/// `kstrtoint(buf, 10, ...)`.
pub(super) fn kstrtoint10(buf: &[u8]) -> Result<i32, FsError> {
    let s = cstr(buf);
    let v: i64 = if let Some(rest) = s.strip_prefix(b"-") {
        let t = kstrtoull_raw(rest, 10)?;
        let neg = (t as i64).wrapping_neg();
        if neg > 0 {
            return Err(FsError::OutOfRange);
        }
        neg
    } else {
        let s = s.strip_prefix(b"+").unwrap_or(s);
        let t = kstrtoull_raw(s, 10)?;
        if (t as i64) < 0 {
            return Err(FsError::OutOfRange);
        }
        t as i64
    };
    i32::try_from(v).map_err(|_| FsError::OutOfRange)
}
