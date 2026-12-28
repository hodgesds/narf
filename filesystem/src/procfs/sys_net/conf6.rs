// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `/proc/sys/net/ipv6/conf/{all,default,<dev>}/*` (`addrconf_sysctl`,
//! net/ipv6/addrconf.c): the values are `narf_lib::sysctl::ipv6`'s, each network
//! namespace with its own. An open file stays with the namespace it was looked up in.

use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_lib::sysctl::ipv6::{self, Key, Target};

use super::super::net::{caller_is_net_admin, callers_net_ns_id, resolve_namespace};
use super::super::{register_proc, ProcFile};
use super::number;
use crate::FsError;

/// The directory below `conf/`.
#[derive(Clone, Debug)]
pub(super) enum Dir {
    All,
    Default,
    /// The kernel's own name of the device.
    Device(String),
}

impl Dir {
    fn target(&self) -> Target<'_> {
        match self {
            Self::All => Target::All,
            Self::Default => Target::Default,
            Self::Device(iface) => Target::Device(iface),
        }
    }

    pub(super) fn name(&self) -> &str {
        match self {
            Self::All => "all",
            Self::Default => "default",
            Self::Device(iface) => iface,
        }
    }
}

/// `None` is `stable_secret`, which is no number.
#[derive(Clone, Debug)]
struct Conf6 {
    dir: Dir,
    key: Option<Key>,
    /// The namespace that a lookup bound the file to, which it does not keep alive,
    /// and the host's ids of the root the file belongs to.
    namespace: Option<(u64, (u32, u32))>,
}

/// Publish the files of the device `iface`, or those of `all` and `default`.
pub(super) fn register(iface: Option<&str>) {
    let dirs = match iface {
        Some(iface) => alloc::vec![Dir::Device(String::from(iface))],
        None => alloc::vec![Dir::All, Dir::Default],
    };
    for dir in dirs {
        for key in Key::all().map(Some).chain([None]) {
            let name = key.map_or("stable_secret", Key::name);
            let path = format!("sys/net/ipv6/conf/{}/{name}", dir.name());
            let file = Conf6 {
                dir: dir.clone(),
                key,
                namespace: None,
            };
            register_proc(&path, Arc::new(file));
        }
    }
}

/// What a writer of the stack refused with.
fn refusal(errno: i32) -> FsError {
    match errno {
        2 => FsError::NotFound,
        5 => FsError::Io(narf_block::BlockError::IOError),
        _ => FsError::InvalidData,
    }
}

impl Conf6 {
    fn net_ns_id(&self) -> u64 {
        match self.namespace {
            Some((id, _)) => id,
            None => callers_net_ns_id().unwrap_or(0),
        }
    }

    /// `grab_header`: the device of an open file may be gone, or be in another namespace
    /// now (-ENOENT).
    fn device_is_there(&self) -> Result<(), FsError> {
        match &self.dir {
            Dir::Device(iface) if !ipv6::has_device(self.net_ns_id(), iface) => {
                Err(FsError::NotFound)
            }
            _ => Ok(()),
        }
    }

    /// What the file shows; EIO where there is no secret.
    fn show(&self) -> Result<String, FsError> {
        self.device_is_there()?;
        let net_ns_id = self.net_ns_id();
        let Some(key) = self.key else {
            let secret = match &self.dir {
                Dir::All => None,
                Dir::Default => ipv6::secret(net_ns_id, None),
                Dir::Device(iface) => ipv6::secret(net_ns_id, Some(iface)),
            };
            let secret = secret.ok_or_else(|| refusal(5))?;
            let groups: Vec<String> = secret
                .chunks_exact(2)
                .map(|pair| format!("{:02x}{:02x}", pair[0], pair[1]))
                .collect();
            return Ok(groups.join(":") + "\n");
        };
        let v = match &self.dir {
            Dir::All => ipv6::all(net_ns_id, key),
            Dir::Default => ipv6::default_value(net_ns_id, key),
            Dir::Device(iface) => ipv6::device_in(net_ns_id, iface, key),
        };
        if key.is_unsigned() {
            return Ok(format!("{}\n", v as u32));
        }
        Ok(format!("{v}\n"))
    }

    /// `addrconf_sysctl_stable_secret`: `conf.all` has none.
    fn set_secret(&self, text: &str) -> Result<(), FsError> {
        let secret: core::net::Ipv6Addr = text.parse().map_err(|_| refusal(5))?;
        let iface = match &self.dir {
            Dir::All => return Err(refusal(5)),
            Dir::Default => None,
            Dir::Device(iface) => Some(iface.as_str()),
        };
        if ipv6::set_secret(self.net_ns_id(), iface, secret.octets()) {
            Ok(())
        } else {
            Err(FsError::NotFound)
        }
    }
}

impl ProcFile for Conf6 {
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

    fn writable(&self) -> bool {
        !self.key.is_some_and(Key::is_read_only)
    }

    fn perms(&self) -> u16 {
        match self.key {
            Some(_) if self.writable() => 0o644,
            Some(_) => 0o444,
            None => 0o600,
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

    fn write(&self, buf: &[u8]) -> Result<usize, FsError> {
        if !self.writable() {
            return Err(FsError::ReadOnly);
        }
        self.device_is_there()?;
        let text = core::str::from_utf8(buf).map_err(|_| FsError::InvalidData)?;
        let text = text.trim_matches(|c: char| c.is_whitespace() || c == '\0');
        let Some(key) = self.key else {
            self.set_secret(text)?;
            return Ok(buf.len());
        };
        let v = if key.is_unsigned() {
            number::uint(text)? as i32
        } else {
            number::int(text)?
        };
        if !key.takes(v) {
            return Err(FsError::InvalidData);
        }
        ipv6::write(self.net_ns_id(), self.dir.target(), key, v).map_err(refusal)?;
        Ok(buf.len())
    }
}

/// `register_net_sysctl_sz`: each namespace has its own `conf.all`. `stable_secret`
/// says nothing until it is set, and takes nothing but an address.
fn conf6_files_belong_to_their_namespace() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    const NET: u64 = 0x7636_0001;
    const DEV: &str = "smoke-secret6";
    ipv6::init_namespace(NET, 0);
    ipv6::init_device_conf(NET, DEV, 1500);
    let file = |namespace: u64, dir: Dir, key: Option<Key>| Conf6 {
        dir,
        key,
        namespace: Some((namespace, (0, 0))),
    };
    let dev = || Dir::Device(String::from(DEV));
    let run = || {
        let before = ipv6::all(0, Key::MaxAddresses);
        let own = file(NET, Dir::All, Some(Key::MaxAddresses));
        if own.write(b"5\n").is_err() || own.read() != b"5\n" {
            return Err("a namespace cannot set its own conf.all");
        }
        if ipv6::all(0, Key::MaxAddresses) != before {
            return Err("a namespace changed conf.all of the initial one");
        }
        let routed = file(NET, Dir::All, Some(Key::McForwarding));
        if routed.perms() != 0o444 || routed.write(b"1\n") != Err(FsError::ReadOnly) {
            return Err("mc_forwarding can be written");
        }
        let wide = file(NET, dev(), Some(Key::Ioam6IdWide));
        if wide.read() != b"4294967295\n" || wide.write(b"4294967294\n").is_err() {
            return Err("ioam6_id_wide has not 32 bits");
        }
        if wide.read() != b"4294967294\n" || wide.write(b"-1\n").is_ok() {
            return Err("ioam6_id_wide is below 0");
        }
        let metric = file(NET, dev(), Some(Key::RaDefrtrMetric));
        if metric.write(b"4294967295\n").is_err() || metric.read() != b"4294967295\n" {
            return Err("ra_defrtr_metric has not 32 bits");
        }
        if metric.write(b"0\n").is_ok() {
            return Err("ra_defrtr_metric is 0");
        }
        let delay = file(NET, dev(), Some(Key::RtrSolicitDelay));
        if delay.write(b"0x20c49b\n").is_err() || delay.read() != b"2147483\n" {
            return Err("a time is not taken in base 16");
        }
        if delay.write(b"2147484\n").is_ok() {
            return Err("a time is longer than the jiffies of an int");
        }
        let segments = file(NET, dev(), Some(Key::RplSegEnabled));
        if segments.write(b"2\n").is_ok() || segments.write(b"01\n").is_err() {
            return Err("rpl_seg_enabled is something else than 0 or 1");
        }
        let secret = file(NET, dev(), None);
        let mut buf = [0u8; 64];
        if secret.read_at(0, &mut buf).is_ok() || secret.write(b"abc\n").is_ok() {
            return Err("stable_secret has a value without having been given one");
        }
        if secret.write(b"2001:db8::1\n").is_err()
            || secret.read() != b"2001:0db8:0000:0000:0000:0000:0000:0001\n"
        {
            return Err("stable_secret is not what was written");
        }
        if ipv6::device_in(NET, DEV, Key::AddrGenMode) != ipv6::GEN_MODE_STABLE_PRIVACY {
            return Err("a device with a secret does not make its addresses with it");
        }
        if file(NET, Dir::All, None).write(b"::1\n").is_ok() {
            return Err("conf.all has a secret");
        }
        // The device is in the initial namespace now.
        ipv6::forget_device_conf(DEV);
        ipv6::init_device_conf(0, DEV, 1500);
        let hops = file(NET, dev(), Some(Key::HopLimit));
        for old in [&secret, &hops] {
            let write = old.write(b"::1\n");
            if old.read_at(0, &mut buf) != Err(FsError::NotFound) || write != Err(FsError::NotFound)
            {
                return Err("a file stayed with a device that left its namespace");
            }
        }
        let new = file(0, dev(), Some(Key::HopLimit));
        if new.write(b"65\n").is_err() || new.read() != b"65\n" {
            return Err("a device cannot be set where it is now");
        }
        Ok(())
    };
    let outcome = run();
    ipv6::remove_namespace(NET);
    ipv6::forget_device_conf(DEV);
    if outcome.is_ok()
        && (ipv6::write(NET, Target::All, Key::MaxAddresses, 1).is_ok()
            || file(NET, Dir::Default, None).write(b"::1\n").is_ok())
    {
        return TestResult::Fail("a namespace that is gone took a value");
    }
    match outcome {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}
narf_kernel_test::kernel_test_in!(
    "filesystem/procfs/sys-net-ipv6-conf",
    conf6_files_belong_to_their_namespace
);
