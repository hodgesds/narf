// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `net.ipv6.conf.{all,default,<dev>}.*` (Linux `ipv6_devconf`): the keys
//! NetworkManager writes for a device it manages. NetworkManager runs its own
//! router discovery and sets the device's `accept_ra` to 0 and
//! `addr_gen_mode` to 1 (none), so the kernel takes no router, route,
//! prefix or address from an RA. The values live here because the IPv6
//! stack in `narf-net` reads them and `narf-filesystem` publishes them.

use alloc::collections::BTreeMap;
use alloc::string::String;
use core::sync::atomic::{AtomicI32, Ordering};

use crate::sync::IrqSafeSpinLock;

/// A per-device IPv6 key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Key {
    AcceptRa,
    Autoconf,
    UseTempaddr,
    DisableIpv6,
    AddrGenMode,
    HopLimit,
    Mtu,
    Forwarding,
    AcceptRedirects,
    MaxAddresses,
    AcceptDad,
    DadTransmits,
    KeepAddrOnDown,
    IgnoreRoutesWithLinkdown,
}

const KEYS: usize = 14;

impl Key {
    /// Every key, in procfs order.
    pub const ALL: [Key; KEYS] = [
        Key::AcceptRa,
        Key::Autoconf,
        Key::UseTempaddr,
        Key::DisableIpv6,
        Key::AddrGenMode,
        Key::HopLimit,
        Key::Mtu,
        Key::Forwarding,
        Key::AcceptRedirects,
        Key::MaxAddresses,
        Key::AcceptDad,
        Key::DadTransmits,
        Key::KeepAddrOnDown,
        Key::IgnoreRoutesWithLinkdown,
    ];

    /// The file name under `conf/<dev>/`.
    pub fn name(self) -> &'static str {
        match self {
            Key::AcceptRa => "accept_ra",
            Key::Autoconf => "autoconf",
            Key::UseTempaddr => "use_tempaddr",
            Key::DisableIpv6 => "disable_ipv6",
            Key::AddrGenMode => "addr_gen_mode",
            Key::HopLimit => "hop_limit",
            Key::Mtu => "mtu",
            Key::Forwarding => "forwarding",
            Key::AcceptRedirects => "accept_redirects",
            Key::MaxAddresses => "max_addresses",
            Key::AcceptDad => "accept_dad",
            Key::DadTransmits => "dad_transmits",
            Key::KeepAddrOnDown => "keep_addr_on_down",
            Key::IgnoreRoutesWithLinkdown => "ignore_routes_with_linkdown",
        }
    }

    /// The values a write may set (the key's `proc_handler` bounds):
    /// `addrconf_sysctl_addr_gen_mode` takes 0..=3, `hop_limit` is
    /// `proc_dointvec_minmax` 1..=255, `addrconf_sysctl_mtu` starts at
    /// IPV6_MIN_MTU, `addrconf_sysctl_forwarding` is minmax 0..=1,
    /// and the rest are `proc_dointvec`.
    pub fn bounds(self) -> (i32, i32) {
        match self {
            Key::AddrGenMode => (0, 3),
            Key::HopLimit => (1, 255),
            Key::Mtu => (1280, 65535),
            Key::Forwarding => (0, 1),
            _ => (i32::MIN, i32::MAX),
        }
    }

    fn index(self) -> usize {
        self as usize
    }

    /// `ipv6_devconf`'s default, where it is not `ipv6_devconf_dflt`'s.
    const fn linux_default_all(self) -> i32 {
        match self {
            Key::AcceptDad => 0,
            _ => self.linux_default(),
        }
    }

    /// Linux `ipv6_devconf_dflt` defaults.
    const fn linux_default(self) -> i32 {
        match self {
            Key::AcceptRa | Key::Autoconf | Key::AcceptRedirects => 1,
            Key::AcceptDad | Key::DadTransmits => 1,
            Key::UseTempaddr | Key::DisableIpv6 | Key::AddrGenMode | Key::Forwarding => 0,
            Key::KeepAddrOnDown | Key::IgnoreRoutesWithLinkdown => 0,
            Key::HopLimit => 64,
            Key::Mtu => 1280,
            // IPV6_MAX_ADDRESSES.
            Key::MaxAddresses => 16,
        }
    }
}

const fn defaults() -> [AtomicI32; KEYS] {
    [
        AtomicI32::new(Key::AcceptRa.linux_default()),
        AtomicI32::new(Key::Autoconf.linux_default()),
        AtomicI32::new(Key::UseTempaddr.linux_default()),
        AtomicI32::new(Key::DisableIpv6.linux_default()),
        AtomicI32::new(Key::AddrGenMode.linux_default()),
        AtomicI32::new(Key::HopLimit.linux_default()),
        AtomicI32::new(Key::Mtu.linux_default()),
        AtomicI32::new(Key::Forwarding.linux_default()),
        AtomicI32::new(Key::AcceptRedirects.linux_default()),
        AtomicI32::new(Key::MaxAddresses.linux_default()),
        AtomicI32::new(Key::AcceptDad.linux_default()),
        AtomicI32::new(Key::DadTransmits.linux_default()),
        AtomicI32::new(Key::KeepAddrOnDown.linux_default()),
        AtomicI32::new(Key::IgnoreRoutesWithLinkdown.linux_default()),
    ]
}

static ALL: [AtomicI32; KEYS] = {
    let mut all = defaults();
    all[Key::AcceptDad as usize] = AtomicI32::new(Key::AcceptDad.linux_default_all());
    all
};
static DEFAULT: [AtomicI32; KEYS] = defaults();

/// The values of each interface that has some of its own, by its name.
static DEV_CONF: IrqSafeSpinLock<BTreeMap<String, [i32; KEYS]>> =
    IrqSafeSpinLock::new(BTreeMap::new());

/// `conf.all.<key>`.
pub fn all(key: Key) -> i32 {
    ALL[key.index()].load(Ordering::Relaxed)
}

/// Write `conf.all.<key>`. `disable_ipv6` reaches every device, as
/// `addrconf_disable_ipv6` writes it into each `inet6_dev`;
/// `forwarding` likewise (`addrconf_sysctl_forwarding` writes
/// every device's `cnf.forwarding` and the default), and
/// `ignore_routes_with_linkdown` (`addrconf_fixup_linkdown`).
pub fn set_all(key: Key, v: i32) {
    ALL[key.index()].store(v, Ordering::Relaxed);
    if matches!(
        key,
        Key::DisableIpv6 | Key::Forwarding | Key::IgnoreRoutesWithLinkdown
    ) {
        DEFAULT[key.index()].store(v, Ordering::Relaxed);
        for values in DEV_CONF.lock().values_mut() {
            values[key.index()] = v;
        }
    }
}

/// `conf.default.<key>`, which seeds new devices.
pub fn default_value(key: Key) -> i32 {
    DEFAULT[key.index()].load(Ordering::Relaxed)
}

/// Write `conf.default.<key>`.
pub fn set_default(key: Key, v: i32) {
    DEFAULT[key.index()].store(v, Ordering::Relaxed);
}

fn seeded() -> [i32; KEYS] {
    let mut values = [0; KEYS];
    for key in Key::ALL {
        values[key.index()] = default_value(key);
    }
    values
}

/// `<dev>`'s value of `key`, `conf.default`'s for an unseeded device.
pub fn device(iface: &str, key: Key) -> i32 {
    let g = DEV_CONF.lock();
    match g.get(iface) {
        Some(values) => values[key.index()],
        None => default_value(key),
    }
}

/// Write `<dev>`'s `key`.
pub fn set_device(iface: &str, key: Key, v: i32) {
    let mut g = DEV_CONF.lock();
    match g.get_mut(iface) {
        Some(values) => values[key.index()] = v,
        None => {
            let mut values = seeded();
            values[key.index()] = v;
            g.insert(String::from(iface), values);
        }
    }
}

/// Seed `iface` from `conf.default`, its `mtu` from the device's
/// (`ipv6_add_dev`: `ndev->cnf.mtu6 = dev->mtu`).
pub fn init_device_conf(iface: &str, mtu: u32) {
    let mut g = DEV_CONF.lock();
    if g.contains_key(iface) {
        return;
    }
    let mut values = seeded();
    values[Key::Mtu.index()] = mtu.min(i32::MAX as u32) as i32;
    g.insert(String::from(iface), values);
}

/// Drop `iface`'s values when it goes away.
pub fn forget_device_conf(iface: &str) {
    DEV_CONF.lock().remove(iface);
}

/// `in6_dev->cnf.forwarding`: whether `iface` forwards IPv6
/// transit packets (#2034). The `ip6_forward` decision reads
/// this; route lookup + emission are the remaining lane.
pub fn device_forwarding(iface: &str) -> bool {
    device(iface, Key::Forwarding) != 0
}

/// `conf.all.forwarding`: the global forwarding setting.
pub fn all_forwarding() -> bool {
    all(Key::Forwarding) != 0
}

/// `ipv6_accept_ra(idev)`: whether `iface` processes router
/// advertisements. Forwarding's `accept_ra == 2` hybrid mode
/// does not arise until the forwarding datapath lands.
pub fn accept_ra(iface: &str) -> bool {
    device(iface, Key::AcceptRa) != 0
}

/// Whether the addresses of `iface` without an end stay when it is set down:
/// `keep_addr_on_down` for all or, where that is 0, of the device is above 0,
/// and IPv6 is not disabled for it (`addrconf_ifdown`).
pub fn keep_addr_on_down(iface: &str) -> bool {
    let keep = match all(Key::KeepAddrOnDown) {
        0 => device(iface, Key::KeepAddrOnDown),
        keep => keep,
    };
    keep > 0 && device(iface, Key::DisableIpv6) == 0
}

/// `ip6_ignore_linkdown`: whether IPv6 routes out of `iface` go unused while it
/// has no carrier.
pub fn ignores_routes_with_linkdown(iface: &str) -> bool {
    device(iface, Key::IgnoreRoutesWithLinkdown) != 0
}

/// `in6_dev->cnf.autoconf`: whether a prefix makes SLAAC addresses.
pub fn autoconf(iface: &str) -> bool {
    device(iface, Key::Autoconf) != 0
}

/// `in6_dev->cnf.use_tempaddr`: above 0, SLAAC adds RFC 8981 temporary
/// addresses.
pub fn use_tempaddr(iface: &str) -> i32 {
    device(iface, Key::UseTempaddr)
}

/// `in6_dev->cnf.accept_redirects`: whether a router's Redirect changes
/// the first hop of a destination (RFC 4861 §8.3).
pub fn accept_redirects(iface: &str) -> bool {
    device(iface, Key::AcceptRedirects) != 0
}

/// `in6_dev->cnf.max_addresses`: with this many addresses, `iface` takes
/// no more from router advertisements; 0 sets no limit.
pub fn max_addresses(iface: &str) -> i32 {
    device(iface, Key::MaxAddresses)
}

/// How many probes duplicate address detection sends on `iface`
/// (`dad_transmits`, kept in a u8: `ifp->dad_probes`); `None` if it does
/// not run there: `accept_dad` is below 1 for the device and for all
/// (`addrconf_dad_begin`).
pub fn dad_probes(iface: &str) -> Option<u8> {
    (all(Key::AcceptDad) >= 1 || device(iface, Key::AcceptDad) >= 1)
        .then(|| device(iface, Key::DadTransmits) as u8)
}

/// Turn RFC 8981 addresses off for `iface`: no random identifier was
/// free (`ipv6_create_tempaddr` past `regen_max_retry`).
pub fn give_up_tempaddr(iface: &str) {
    set_device(iface, Key::UseTempaddr, -1);
}

/// Every value back at its Linux default. Test-only.
pub fn __reset_for_test() {
    for key in Key::ALL {
        ALL[key.index()].store(key.linux_default_all(), Ordering::Relaxed);
        DEFAULT[key.index()].store(key.linux_default(), Ordering::Relaxed);
    }
    DEV_CONF.lock().clear();
}
