// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `/proc/sys/net/ipv6/*` and its `route` and `icmp` (`ipv6_sysctl_net_init`,
//! net/ipv6/sysctl_net_ipv6.c of v6.17), and what the files of `net.ipv6` have in common
//! (net/sysctl_net.c): the values are `narf_lib::sysctl::ipv6_net`'s, each network
//! namespace with its own. An open file stays with the namespace it was looked up in.

use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt::Debug;
use core::sync::atomic::Ordering;

use narf_lib::sysctl::ipv6_net::{self as sysctl, Where};

use super::super::net::{caller_is_net_admin, callers_net_ns_id, resolve_namespace};
use super::super::{register_proc, ProcFile};
use crate::FsError;

/// A value of a network namespace, as its file has it.
pub(super) trait NetValue: Clone + Debug + Send + Sync + 'static {
    /// What the file shows.
    fn show(&self, net_ns_id: u64) -> Result<String, FsError>;

    /// Take a written value.
    fn store(&self, net_ns_id: u64, text: &str) -> Result<(), FsError>;

    /// Take what is written behind the start of the file: the rest of a list that more
    /// than one write gives (`proc_do_large_bitmap`). `None` if there is no list.
    fn append(&self, _net_ns_id: u64, _text: &str) -> Option<Result<(), FsError>> {
        None
    }

    fn mode(&self) -> u16 {
        0o644
    }
}

/// The file of a [`NetValue`].
#[derive(Clone, Debug)]
pub(super) struct NetFile<V> {
    value: V,
    /// The namespace that a lookup bound the file to, which it does not keep alive,
    /// and the host's ids of the root the file belongs to.
    namespace: Option<(u64, (u32, u32))>,
}

impl<V: NetValue> NetFile<V> {
    /// Publish `value` as `path`, which is below `/proc/sys`.
    pub(super) fn register(path: &str, value: V) {
        let file = Self {
            value,
            namespace: None,
        };
        register_proc(&format!("sys/{path}"), Arc::new(file));
    }

    /// The file as namespace `net_ns_id` has it.
    pub(super) fn of(value: V, net_ns_id: u64) -> Self {
        Self {
            value,
            namespace: Some((net_ns_id, (0, 0))),
        }
    }

    fn net_ns_id(&self) -> u64 {
        match self.namespace {
            Some((id, _)) => id,
            None => callers_net_ns_id().unwrap_or(0),
        }
    }
}

impl<V: NetValue> ProcFile for NetFile<V> {
    fn net_view(&self, target: Option<u64>) -> Option<Arc<dyn ProcFile>> {
        if target.is_some() {
            return None;
        }
        let namespace = resolve_namespace(None)?;
        Some(Arc::new(Self {
            value: self.value.clone(),
            namespace: Some((namespace.id(), namespace.root())),
        }))
    }

    fn read(&self) -> Vec<u8> {
        let shown = self.value.show(self.net_ns_id());
        shown.map(String::into_bytes).unwrap_or_default()
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, FsError> {
        let shown = self.value.show(self.net_ns_id())?;
        super::super::slice_read(shown.as_bytes(), offset, buf)
    }

    fn writable(&self) -> bool {
        self.value.mode() & 0o200 != 0
    }

    fn perms(&self) -> u16 {
        self.value.mode()
    }

    /// `net_ctl_set_ownership`.
    fn owners(&self) -> (u32, u32) {
        self.namespace.map_or((0, 0), |(_, root)| root)
    }

    /// `net_ctl_permissions`: CAP_NET_ADMIN over the namespace is as good as being the
    /// owner.
    fn grants_owner_mode(&self) -> bool {
        caller_is_net_admin(self.net_ns_id())
    }

    fn write(&self, buf: &[u8]) -> Result<usize, FsError> {
        self.write_at(0, buf)
    }

    fn write_at(&self, offset: u64, buf: &[u8]) -> Result<usize, FsError> {
        if !self.writable() {
            return Err(FsError::ReadOnly);
        }
        let text = core::str::from_utf8(buf).map_err(|_| FsError::InvalidData)?;
        let text = text.trim_matches(|c: char| c.is_whitespace() || c == '\0');
        if offset == 0 {
            self.value.store(self.net_ns_id(), text)?;
        } else if let Some(appended) = self.value.append(self.net_ns_id(), text) {
            appended?;
        }
        // Else `proc_first_pos_non_zero_ignore`.
        Ok(buf.len())
    }
}

/// What a file of `net.ipv6` has.
#[derive(Clone, Copy, Debug)]
enum Key6 {
    Number(&'static sysctl::File),
    /// `icmp/ratemask`.
    RateMask,
    /// `route/flush`, which has the routes that ended collected.
    Flush,
    /// `ip6frag_secret_interval`.
    SecretInterval,
}

fn number(text: &str) -> Result<i64, FsError> {
    text.parse::<i64>().map_err(|_| FsError::InvalidData)
}

/// An int, as `proc_dointvec` takes one.
pub(super) fn int(text: &str) -> Result<i32, FsError> {
    text.parse::<i32>().map_err(|_| FsError::InvalidData)
}

/// ENOENT for a namespace that is gone (`grab_header`).
fn there(is_there: bool) -> Result<(), FsError> {
    if is_there {
        Ok(())
    } else {
        Err(FsError::NotFound)
    }
}

/// `proc_do_large_bitmap`: numbers and ranges of them, between commas.
fn parse_mask(text: &str) -> Result<sysctl::RateMask, FsError> {
    let mut mask = [0u64; 4];
    if text.is_empty() {
        return Ok(mask);
    }
    for item in text.split(',') {
        let (first, last) = item.split_once('-').unwrap_or((item, item));
        let bit = |text: &str| text.parse::<u8>().map_err(|_| FsError::InvalidData);
        let (first, last) = (bit(first)?, bit(last)?);
        if first > last {
            return Err(FsError::InvalidData);
        }
        for bit in first..=last {
            mask[usize::from(bit) / 64] |= 1 << (bit % 64);
        }
    }
    Ok(mask)
}

fn show_mask(mask: sysctl::RateMask) -> String {
    let has = |bit: usize| bit < 256 && mask[bit / 64] & (1 << (bit % 64)) != 0;
    let mut items = Vec::new();
    let mut bit = 0;
    while bit < 256 {
        let first = bit;
        while has(bit) {
            bit += 1;
        }
        match bit - first {
            0 => bit += 1,
            1 => items.push(format!("{first}")),
            _ => items.push(format!("{first}-{}", bit - 1)),
        }
    }
    items.join(",") + "\n"
}

impl NetValue for Key6 {
    fn show(&self, net_ns_id: u64) -> Result<String, FsError> {
        there(sysctl::has_namespace(net_ns_id))?;
        match self {
            Self::Number(file) => Ok(format!("{}\n", file.read(net_ns_id))),
            Self::RateMask => Ok(show_mask(sysctl::ratemask(net_ns_id))),
            Self::Flush => Err(FsError::InvalidData),
            Self::SecretInterval => {
                let v = sysctl::FRAG_SECRET_INTERVAL.load(Ordering::Relaxed);
                Ok(format!("{v}\n"))
            }
        }
    }

    fn store(&self, net_ns_id: u64, text: &str) -> Result<(), FsError> {
        match self {
            Self::Number(file) => {
                let taken = file.write(net_ns_id, number(text)?);
                there(taken.ok_or(FsError::InvalidData)?)
            }
            Self::RateMask => there(sysctl::set_ratemask(net_ns_id, parse_mask(text)?)),
            Self::Flush => {
                int(text)?;
                there(sysctl::has_namespace(net_ns_id))?;
                sysctl::flush_routes(net_ns_id);
                Ok(())
            }
            Self::SecretInterval => {
                sysctl::FRAG_SECRET_INTERVAL.store(int(text)?, Ordering::Relaxed);
                Ok(())
            }
        }
    }

    fn append(&self, net_ns_id: u64, text: &str) -> Option<Result<(), FsError>> {
        matches!(self, Self::RateMask).then(|| {
            let mut mask = parse_mask(text)?;
            for (word, had) in mask.iter_mut().zip(sysctl::ratemask(net_ns_id)) {
                *word |= had;
            }
            there(sysctl::set_ratemask(net_ns_id, mask))
        })
    }

    fn mode(&self) -> u16 {
        match self {
            Self::Flush => 0o200,
            _ => 0o644,
        }
    }
}

/// The files that hold no plain number, and which namespaces have them.
static OTHERS: [(&str, Key6, Where); 3] = [
    ("icmp/ratemask", Key6::RateMask, Where::Everywhere),
    ("route/flush", Key6::Flush, Where::HostUsers),
    (
        "ip6frag_secret_interval",
        Key6::SecretInterval,
        Where::Initial,
    ),
];

/// Publish the files.
pub(super) fn register() {
    for file in sysctl::FILES {
        NetFile::register(&format!("net/ipv6/{}", file.path), Key6::Number(file));
    }
    for (path, key, _) in &OTHERS {
        NetFile::register(&format!("net/ipv6/{path}"), *key);
    }
}

/// Whether the caller's namespace has the file `path` of `net/ipv6`.
pub(super) fn is_here(path: &[&str]) -> bool {
    let is = |file: &str| file.split('/').eq(path.iter().copied());
    // `ipv6_rotable`.
    if matches!(path, ["mld_max_msf" | "mld_qrv"]) {
        return callers_net_ns_id().is_none_or(|id| id == 0);
    }
    let number = sysctl::FILES.iter().find(|file| is(file.path));
    let other = OTHERS.iter().find(|(path, ..)| is(path));
    let place = number.map(|file| file.place);
    match place.or(other.map(|(_, _, place)| *place)) {
        Some(Where::Initial) => callers_net_ns_id().is_none_or(|id| id == 0),
        Some(Where::HostUsers) => is_of_host_users(),
        Some(Where::Everywhere) | None => true,
    }
}

/// `net->user_ns == &init_user_ns` for the caller's namespace.
pub(super) fn is_of_host_users() -> bool {
    resolve_namespace(None).is_none_or(|namespace| namespace.is_of_host_users())
}

/// `ipv6_sysctl_net_init`: each namespace has its own values, which it starts with at
/// Linux's defaults, and takes nothing out of their bounds.
fn net6_files_belong_to_their_namespace() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    const NET: u64 = 0x7636_0002;
    let file = |net_ns_id: u64, path: &str| {
        let number = sysctl::FILES.iter().find(|file| file.path == path);
        let other = OTHERS.iter().find(|(name, ..)| *name == path);
        let key = number
            .map(Key6::Number)
            .or(other.map(|(_, key, _)| *key))
            .unwrap_or(Key6::Flush);
        NetFile::of(key, net_ns_id)
    };
    let mut buf = [0u8; 64];
    let mut run = || {
        for (path, starts_at) in [
            ("idgen_retries", "3\n"),
            ("auto_flowlabels", "1\n"),
            ("max_hbh_length", "2147483647\n"),
            ("ioam6_id_wide", "72057594037927935\n"),
            ("route/mtu_expires", "600\n"),
            ("route/gc_min_interval_ms", "500\n"),
            ("icmp/ratemask", "0-1,3-127\n"),
        ] {
            if file(NET, path).read() != starts_at.as_bytes() {
                return Err("a namespace does not start with Linux's defaults");
            }
        }
        let host = file(0, "idgen_retries").read();
        if file(NET, "idgen_retries").write(b"9\n").is_err()
            || file(NET, "idgen_retries").read() != b"9\n"
            || file(0, "idgen_retries").read() != host
        {
            return Err("a namespace has not its own value");
        }
        let out_of_bounds: [(&str, &[u8]); 8] = [
            ("auto_flowlabels", b"4\n"),
            ("fib_multipath_hash_fields", b"0\n"),
            ("ioam6_id", b"16777216\n"),
            ("ip6frag_high_thresh", b"1\n"),
            ("ip6frag_time", b"2147484\n"),
            ("icmp/ratemask", b"3-1\n"),
            ("icmp/ratemask", b"256\n"),
            ("max_hbh_length", b"many\n"),
        ];
        for (path, wrong) in out_of_bounds {
            if file(NET, path).write(wrong) != Err(FsError::InvalidData) {
                return Err("a file took a value that is out of its bounds");
            }
        }
        let seconds = file(NET, "route/gc_min_interval");
        if seconds.write(b"2\n").is_err()
            || file(NET, "route/gc_min_interval_ms").read() != b"2000\n"
        {
            return Err("gc_min_interval is not the same in seconds and in milliseconds");
        }
        let mask = file(NET, "icmp/ratemask");
        if mask.write(b"1,3-5,129\n").is_err()
            || mask.write_at(10, b"255").is_err()
            || mask.read() != b"1,3-5,129,255\n"
            || sysctl::is_rate_limited(NET, 2)
            || !sysctl::is_rate_limited(NET, 129)
        {
            return Err("ratemask is not the list that was written");
        }
        let flush = file(NET, "route/flush");
        if flush.read_at(0, &mut buf).is_ok() || flush.write(b"1\n").is_err() {
            return Err("route/flush is not there to be written alone");
        }
        Ok(())
    };
    narf_lib::sysctl::ipv6::init_namespace(NET, 0);
    let outcome = run();
    narf_lib::sysctl::ipv6::remove_namespace(NET);
    if outcome.is_ok() && file(NET, "idgen_retries").write(b"1\n") != Err(FsError::NotFound) {
        return TestResult::Fail("a namespace that is gone took a value");
    }
    match outcome {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}
narf_kernel_test::kernel_test_in!(
    "filesystem/procfs/sys-net-ipv6",
    net6_files_belong_to_their_namespace
);
