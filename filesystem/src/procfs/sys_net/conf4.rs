// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `/proc/sys/net/ipv4/conf/{all,default,<dev>}/*` and `ip_forward` (`devinet_sysctl`,
//! net/ipv4/devinet.c): the values are `narf_lib::sysctl::ipv4_conf`'s, each network
//! namespace with its own. An open file stays with the namespace it was looked up in.

use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_lib::sysctl::ipv4_conf::{self, Key, Target};

use super::super::net::{caller_is_net_admin, callers_net_ns_id, resolve_namespace};
use super::super::{register_proc, ProcFile};
use super::conf6::Dir;
use crate::FsError;

/// Every setting by the name of its file (`devinet_vars`).
const KEYS: [(&str, Key); ipv4_conf::MAX] = [
    ("forwarding", Key::Forwarding),
    ("mc_forwarding", Key::McForwarding),
    ("bc_forwarding", Key::BcForwarding),
    ("accept_redirects", Key::AcceptRedirects),
    ("secure_redirects", Key::SecureRedirects),
    ("shared_media", Key::SharedMedia),
    ("rp_filter", Key::RpFilter),
    ("send_redirects", Key::SendRedirects),
    ("accept_source_route", Key::AcceptSourceRoute),
    ("accept_local", Key::AcceptLocal),
    ("src_valid_mark", Key::SrcValidMark),
    ("proxy_arp", Key::ProxyArp),
    ("medium_id", Key::MediumId),
    ("bootp_relay", Key::BootpRelay),
    ("log_martians", Key::LogMartians),
    ("tag", Key::Tag),
    ("arp_filter", Key::ArpFilter),
    ("arp_announce", Key::ArpAnnounce),
    ("arp_ignore", Key::ArpIgnore),
    ("arp_accept", Key::ArpAccept),
    ("arp_notify", Key::ArpNotify),
    ("arp_evict_nocarrier", Key::ArpEvictNocarrier),
    ("proxy_arp_pvlan", Key::ProxyArpPvlan),
    ("force_igmp_version", Key::ForceIgmpVersion),
    (
        "igmpv2_unsolicited_report_interval",
        Key::Igmpv2UnsolicitedReportInterval,
    ),
    (
        "igmpv3_unsolicited_report_interval",
        Key::Igmpv3UnsolicitedReportInterval,
    ),
    ("ignore_routes_with_linkdown", Key::IgnoreLinkdown),
    ("drop_gratuitous_arp", Key::DropGratuitousArp),
    ("disable_xfrm", Key::NoXfrm),
    ("disable_policy", Key::NoPolicy),
    ("promote_secondaries", Key::PromoteSecondaries),
    ("route_localnet", Key::RouteLocalnet),
    (
        "drop_unicast_in_l2_multicast",
        Key::DropUnicastInL2Multicast,
    ),
];

#[derive(Clone, Debug)]
struct Conf4 {
    dir: Dir,
    key: Key,
    /// The namespace that a lookup bound the file to, which it does not keep alive,
    /// and the host's ids of the root the file belongs to.
    namespace: Option<(u64, (u32, u32))>,
}

/// Publish the files of the device `iface`, or those of `all` and `default`, and
/// `ip_forward`, which is `conf/all/forwarding`.
pub(super) fn register(iface: Option<&str>) {
    let publish = |path: &str, dir: Dir, key: Key| {
        let namespace = None;
        let file = Conf4 {
            dir,
            key,
            namespace,
        };
        register_proc(path, Arc::new(file));
    };
    let dirs = match iface {
        Some(iface) => alloc::vec![Dir::Device(String::from(iface))],
        None => {
            publish("sys/net/ipv4/ip_forward", Dir::All, Key::Forwarding);
            alloc::vec![Dir::All, Dir::Default]
        }
    };
    for dir in dirs {
        for (name, key) in KEYS {
            let path = format!("sys/net/ipv4/conf/{}/{name}", dir.name());
            publish(&path, dir.clone(), key);
        }
    }
}

impl Conf4 {
    fn net_ns_id(&self) -> u64 {
        match self.namespace {
            Some((id, _)) => id,
            None => callers_net_ns_id().unwrap_or(0),
        }
    }

    /// `grab_header`: the device of an open file may be gone, or be in another namespace
    /// now (-ENOENT).
    fn target(&self) -> Result<Target<'_>, FsError> {
        match &self.dir {
            Dir::All => Ok(Target::All),
            Dir::Default => Ok(Target::Default),
            Dir::Device(iface) if ipv4_conf::has_device(self.net_ns_id(), iface) => {
                Ok(Target::Device(iface))
            }
            Dir::Device(_) => Err(FsError::NotFound),
        }
    }

    fn show(&self) -> Result<String, FsError> {
        let net_ns_id = self.net_ns_id();
        let v = match self.target()? {
            Target::All => ipv4_conf::all(net_ns_id, self.key),
            Target::Default => ipv4_conf::default_value(net_ns_id, self.key),
            Target::Device(iface) => ipv4_conf::device_in(net_ns_id, iface, self.key),
        };
        Ok(format!("{}\n", v as i32))
    }
}

impl ProcFile for Conf4 {
    fn net_view(&self, target: Option<u64>) -> Option<Arc<dyn ProcFile>> {
        if target.is_some() {
            return None;
        }
        let namespace = resolve_namespace(None)?;
        Some(Arc::new(Self {
            namespace: Some((namespace.id(), namespace.root())),
            ..self.clone()
        }))
    }

    fn read(&self) -> Vec<u8> {
        self.show().map(String::into_bytes).unwrap_or_default()
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, FsError> {
        super::super::slice_read(self.show()?.as_bytes(), offset, buf)
    }

    /// `DEVINET_SYSCTL_RO_ENTRY`: only a multicast router changes `mc_forwarding`.
    fn writable(&self) -> bool {
        self.key != Key::McForwarding
    }

    fn perms(&self) -> u16 {
        if self.writable() {
            0o644
        } else {
            0o444
        }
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

    /// `devinet_conf_proc`, `devinet_sysctl_forward`: both run `proc_dointvec`, which takes
    /// every number.
    fn write(&self, buf: &[u8]) -> Result<usize, FsError> {
        if !self.writable() {
            return Err(FsError::ReadOnly);
        }
        let target = self.target()?;
        let text = core::str::from_utf8(buf).map_err(|_| FsError::InvalidData)?;
        let text = text.trim_matches(|c: char| c.is_whitespace() || c == '\0');
        let v = super::number::int(text)?;
        if ipv4_conf::write(self.net_ns_id(), target, self.key, v as u32) {
            Ok(buf.len())
        } else {
            Err(FsError::NotFound)
        }
    }
}

/// `devinet_init_net`: each namespace has its own `conf.all`, `conf.default` and
/// `ip_forward`, which change its own devices alone.
fn conf4_files_belong_to_their_namespace() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    const NET: u64 = 0x7636_0031;
    const OWN: &str = "smoke-conf4-a";
    const OTHER: &str = "smoke-conf4-b";
    let file = |namespace: u64, dir: Dir, key: Key| Conf4 {
        dir,
        key,
        namespace: Some((namespace, (0, 0))),
    };
    let run = || {
        let before = ipv4_conf::all(0, Key::Forwarding);
        let on = u32::from(ipv4_conf::all(NET, Key::Forwarding) == 0);
        let text = format!("{on}\n").into_bytes();
        if file(NET, Dir::All, Key::Forwarding).write(&text).is_err() {
            return Err("a namespace cannot set its own ip_forward");
        }
        let shown = [
            (Dir::All, Key::Forwarding),
            (Dir::Default, Key::Forwarding),
            (Dir::Device(String::from(OWN)), Key::Forwarding),
        ]
        .map(|(dir, key)| file(NET, dir, key).read() == text);
        if shown != [true; 3] {
            return Err("ip_forward did not reach the namespace's devices");
        }
        let forwards = narf_lib::sysctl::ipv4::device_forwarding;
        if ipv4_conf::all(0, Key::Forwarding) != before
            || forwards(OWN) != (on != 0)
            || forwards(OTHER) == (on != 0)
        {
            return Err("ip_forward of a namespace reached another one");
        }
        // The setting for all counts for the devices of its namespace.
        let mode = narf_lib::sysctl::ipv4::rp_filter_mode;
        let others = mode(OTHER);
        let _ = file(NET, Dir::All, Key::RpFilter).write(b"3\n");
        if mode(OWN) != 3 || mode(OTHER) != others {
            return Err("rp_filter of a namespace is not that of its devices alone");
        }
        let negative = file(NET, Dir::All, Key::AcceptLocal);
        if negative.write(b"-1\n").is_err() || negative.read() != b"-1\n" {
            return Err("a negative number was refused");
        }
        if !narf_lib::sysctl::ipv4::accept_local(OWN) || negative.write(b"x\n").is_ok() {
            return Err("a negative number is not on, or no number was taken");
        }
        // The device is in the initial namespace now.
        let old = file(NET, Dir::Device(String::from(OWN)), Key::RpFilter);
        ipv4_conf::forget_device(OWN);
        ipv4_conf::init_device(0, OWN);
        let mut buf = [0u8; 8];
        if old.read_at(0, &mut buf) != Err(FsError::NotFound)
            || old.write(b"1\n") != Err(FsError::NotFound)
        {
            return Err("a file stayed with a device that left its namespace");
        }
        Ok(())
    };
    ipv4_conf::init_namespace(NET, 0);
    ipv4_conf::init_device(NET, OWN);
    // As the one of the namespace starts.
    ipv4_conf::init_device(0, OTHER);
    for name in [OWN, OTHER] {
        ipv4_conf::set_device(name, Key::Forwarding, ipv4_conf::all(NET, Key::Forwarding));
        ipv4_conf::set_device(name, Key::RpFilter, 0);
    }
    let outcome = run();
    for name in [OWN, OTHER] {
        ipv4_conf::forget_device(name);
    }
    ipv4_conf::remove_namespace(NET);
    if file(NET, Dir::All, Key::RpFilter).write(b"1\n") != Err(FsError::NotFound) {
        return TestResult::Fail("a namespace that is gone took a value");
    }
    match outcome {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}
narf_kernel_test::kernel_test_in!(
    "filesystem/procfs/sys_net",
    conf4_files_belong_to_their_namespace
);

/// `devinet_vars`, `ipv4_devconf`, `ipv4_devconf_dflt`: every setting has its file, which starts
/// as on Linux and takes every number, and `mc_forwarding` is there to be read alone. What is
/// written to `conf.default` reaches the devices, but for four settings.
fn conf4_has_all_files_of_linux() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    const NET: u64 = 0x7636_00b6;
    const DEV: &str = "smoke-conf4-c";
    // Those that do not start at 0, for all and for new devices.
    let start = |name: &str| match name {
        "accept_redirects"
        | "secure_redirects"
        | "send_redirects"
        | "shared_media"
        | "arp_evict_nocarrier" => ("1\n", "1\n"),
        "accept_source_route" => ("0\n", "1\n"),
        "igmpv2_unsolicited_report_interval" => ("10000\n", "10000\n"),
        "igmpv3_unsolicited_report_interval" => ("1000\n", "1000\n"),
        _ => ("0\n", "0\n"),
    };
    let run = || {
        for (at, (name, key)) in KEYS.into_iter().enumerate() {
            if KEYS[..at]
                .iter()
                .any(|(other, had)| *other == name || *had == key)
            {
                return Err("two files are for one setting");
            }
            let file = |dir: Dir| Conf4 {
                dir,
                key,
                namespace: Some((NET, (0, 0))),
            };
            let dev = file(Dir::Device(String::from(DEV)));
            let (all, default) = start(name);
            if file(Dir::All).read() != all.as_bytes()
                || file(Dir::Default).read() != default.as_bytes()
                || dev.read() != default.as_bytes()
            {
                return Err("a setting does not start as on Linux");
            }
            if key == Key::McForwarding {
                if dev.perms() != 0o444 || dev.write(b"1\n") != Err(FsError::ReadOnly) {
                    return Err("mc_forwarding can be written");
                }
                continue;
            }
            if file(Dir::Default).write(b"-7\n").is_err() {
                return Err("a setting does not take every number");
            }
            let stays = matches!(
                name,
                "forwarding"
                    | "disable_xfrm"
                    | "disable_policy"
                    | "promote_secondaries"
                    | "drop_unicast_in_l2_multicast"
            );
            if (dev.read() == b"-7\n") == stays {
                return Err("conf.default does not reach the devices as on Linux");
            }
            if dev.write(b"5\n").is_err() || dev.read() != b"5\n" {
                return Err("a device has not its own value");
            }
        }
        Ok(())
    };
    // Not what the initial namespace has by now.
    let inherit = &narf_lib::sysctl::core::DEVCONF_INHERIT_INIT_NET;
    let had = inherit.swap(2, core::sync::atomic::Ordering::Relaxed);
    ipv4_conf::init_namespace(NET, 0);
    inherit.store(had, core::sync::atomic::Ordering::Relaxed);
    ipv4_conf::init_device(NET, DEV);
    let outcome = run();
    ipv4_conf::forget_device(DEV);
    ipv4_conf::remove_namespace(NET);
    match outcome {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}
narf_kernel_test::kernel_test_in!("filesystem/procfs/sys_net", conf4_has_all_files_of_linux);
