// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Driver message levels and device-prefixed logging — Linux
//! `include/linux/netdevice.h` (`enum netif_msg_bits`, `netif_msg_*`,
//! `netif_msg_init`, `netif_level` / `netif_err` / `netif_info` …) and
//! `net/core/dev.c` (`__netdev_printk`, `netdev_err` / `netdev_warn` /
//! `netdev_info` / `netdev_dbg`).
//!
//! A driver keeps its `msg_enable` bitmap (what `ETHTOOL_GMSGLVL` /
//! `SMSGLVL` and netlink DEBUG_GET / DEBUG_SET read and write through
//! `NicControl::msglevel` / `set_msglevel`) and gates its messages with
//! [`netif_msg_link`] etc. or the [`netif_info!`](crate::netif_info) family.
//! [`netdev_err!`](crate::netdev_err) and friends print like Linux
//! `__netdev_printk`: `"<driver> <bus> <ifname>: <message>"` when the
//! interface has driver information (`iface::set_driver_info`),
//! `"<ifname>: <message>"` otherwise. Each [`netdev_dbg!`](crate::netdev_dbg)
//! is a dynamic debug callsite (`narf_console::dynamic_debug`): listed in
//! `dynamic_debug/control`, off until a query (or `dyndbg=`) sets its `p`
//! flag.

// `enum netif_msg_bits` / `NETIF_MSG_*`.
pub const NETIF_MSG_DRV: u32 = 0x0001;
pub const NETIF_MSG_PROBE: u32 = 0x0002;
pub const NETIF_MSG_LINK: u32 = 0x0004;
pub const NETIF_MSG_TIMER: u32 = 0x0008;
pub const NETIF_MSG_IFDOWN: u32 = 0x0010;
pub const NETIF_MSG_IFUP: u32 = 0x0020;
pub const NETIF_MSG_RX_ERR: u32 = 0x0040;
pub const NETIF_MSG_TX_ERR: u32 = 0x0080;
pub const NETIF_MSG_TX_QUEUED: u32 = 0x0100;
pub const NETIF_MSG_INTR: u32 = 0x0200;
pub const NETIF_MSG_TX_DONE: u32 = 0x0400;
pub const NETIF_MSG_RX_STATUS: u32 = 0x0800;
pub const NETIF_MSG_PKTDATA: u32 = 0x1000;
pub const NETIF_MSG_HW: u32 = 0x2000;
pub const NETIF_MSG_WOL: u32 = 0x4000;
/// `NETIF_MSG_CLASS_COUNT`: the names of ETH_SS_MSG_CLASSES.
pub const NETIF_MSG_CLASS_COUNT: u32 = 15;

macro_rules! netif_msg_fns {
    ($($fname:ident => $bit:ident),* $(,)?) => {
        $(
            #[doc = concat!("Linux `", stringify!($fname), "(p)`: `msg_enable & ", stringify!($bit), "`.")]
            #[inline]
            pub const fn $fname(msg_enable: u32) -> bool {
                msg_enable & $bit != 0
            }
        )*
    };
}
netif_msg_fns!(
    netif_msg_drv => NETIF_MSG_DRV,
    netif_msg_probe => NETIF_MSG_PROBE,
    netif_msg_link => NETIF_MSG_LINK,
    netif_msg_timer => NETIF_MSG_TIMER,
    netif_msg_ifdown => NETIF_MSG_IFDOWN,
    netif_msg_ifup => NETIF_MSG_IFUP,
    netif_msg_rx_err => NETIF_MSG_RX_ERR,
    netif_msg_tx_err => NETIF_MSG_TX_ERR,
    netif_msg_tx_queued => NETIF_MSG_TX_QUEUED,
    netif_msg_intr => NETIF_MSG_INTR,
    netif_msg_tx_done => NETIF_MSG_TX_DONE,
    netif_msg_rx_status => NETIF_MSG_RX_STATUS,
    netif_msg_pktdata => NETIF_MSG_PKTDATA,
    netif_msg_hw => NETIF_MSG_HW,
    netif_msg_wol => NETIF_MSG_WOL,
);

/// Linux `netif_msg_init(debug_value, default_msg_enable_bits)`: a
/// negative (or out-of-range, >= 32) module `debug` keeps the default,
/// 0 is none, `n` enables the low `n` classes.
pub const fn netif_msg_init(debug_value: i32, default_msg_enable_bits: u32) -> u32 {
    if debug_value < 0 || debug_value >= 32 {
        return default_msg_enable_bits;
    }
    if debug_value == 0 {
        return 0;
    }
    (1u32 << debug_value) - 1
}

/// `KERN_*` levels `netdev_printk` carries (`<n>` prefix values).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    Emerg = 0,
    Alert = 1,
    Crit = 2,
    Err = 3,
    Warning = 4,
    Notice = 5,
    Info = 6,
    Debug = 7,
}

/// Linux `__netdev_printk`'s prefix for interface `name`: `"<driver>
/// <bus> <name>"` when the driver published its information with a bus
/// address (`dev_driver_string(parent)`, `dev_name(parent)`), else
/// `"<name>"`.
pub fn netdev_prefix(name: &str) -> alloc::string::String {
    netdev_prefix_in(0, name)
}

/// [`netdev_prefix`] for a device of namespace `net_ns_id`, which may be its `lo`.
fn netdev_prefix_in(net_ns_id: u64, name: &str) -> alloc::string::String {
    // `netdev_name` + `netdev_reg_state`: a device without a name (or
    // still the `eth%d` template) is not registered yet.
    if name.is_empty() || name.contains('%') {
        return alloc::string::String::from(UNNAMED_UNINITIALIZED);
    }
    let ifname = crate::iface::ifname_in(net_ns_id, name);
    match crate::iface::driver_info(name) {
        Some((driver, _, bus)) if !bus.is_empty() => alloc::format!("{driver} {bus} {ifname}"),
        _ => alloc::string::String::from(&*ifname),
    }
}

/// `netdev_name(dev)` (`"(unnamed net_device)"`) and `netdev_reg_state(dev)`
/// (`" (uninitialized)"`) of a device before `register_netdevice` named it.
pub const UNNAMED_UNINITIALIZED: &str = "(unnamed net_device) (uninitialized)";

/// Linux `netdev_printk(level, dev, fmt, ...)`.
pub fn netdev_printk(level: Level, name: &str, args: core::fmt::Arguments<'_>) {
    netdev_printk_in(0, level, name, args);
}

/// [`netdev_printk`] for a device of namespace `net_ns_id`, which may be its `lo`.
pub(crate) fn netdev_printk_in(
    net_ns_id: u64,
    level: Level,
    name: &str,
    args: core::fmt::Arguments<'_>,
) {
    use core::fmt::Write as _;
    use narf_console::PriorityWriter as P;
    // `dev_printk_emit(level[1] - '0', ...)`: the record carries the
    // `KERN_*` level (`dmesg` shows it; `console_loglevel` filters only the
    // physical console).
    let prefix = netdev_prefix_in(net_ns_id, name);
    let _ = match level {
        Level::Emerg => writeln!(P::<0>, "{prefix}: {args}"),
        Level::Alert => writeln!(P::<1>, "{prefix}: {args}"),
        Level::Crit => writeln!(P::<2>, "{prefix}: {args}"),
        Level::Err => writeln!(P::<3>, "{prefix}: {args}"),
        Level::Warning => writeln!(P::<4>, "{prefix}: {args}"),
        Level::Notice => writeln!(P::<5>, "{prefix}: {args}"),
        Level::Info => writeln!(P::<6>, "{prefix}: {args}"),
        Level::Debug => writeln!(P::<7>, "{prefix}: {args}"),
    };
}

/// Linux `netdev_err(dev, fmt, ...)`.
#[macro_export]
macro_rules! netdev_err {
    ($name:expr, $($arg:tt)*) => {
        $crate::netdev_printk::netdev_printk(
            $crate::netdev_printk::Level::Err, $name, format_args!($($arg)*))
    };
}
/// Linux `netdev_warn(dev, fmt, ...)`.
#[macro_export]
macro_rules! netdev_warn {
    ($name:expr, $($arg:tt)*) => {
        $crate::netdev_printk::netdev_printk(
            $crate::netdev_printk::Level::Warning, $name, format_args!($($arg)*))
    };
}
/// Linux `netdev_notice(dev, fmt, ...)`.
#[macro_export]
macro_rules! netdev_notice {
    ($name:expr, $($arg:tt)*) => {
        $crate::netdev_printk::netdev_printk(
            $crate::netdev_printk::Level::Notice, $name, format_args!($($arg)*))
    };
}
/// Linux `netdev_info(dev, fmt, ...)`.
#[macro_export]
macro_rules! netdev_info {
    ($name:expr, $($arg:tt)*) => {
        $crate::netdev_printk::netdev_printk(
            $crate::netdev_printk::Level::Info, $name, format_args!($($arg)*))
    };
}
/// Linux `__dynamic_netdev_dbg`: an enabled [`netdev_dbg!`](crate::netdev_dbg)
/// site's message. The dynamic debug prefix and `"<driver> <bus>
/// <ifname>"` when the interface has a bus parent, else `"<ifname>"` (or
/// the unregistered-device name) without the prefix, as Linux prints it.
#[doc(hidden)]
pub fn __netdev_dbg(
    site: &narf_console::dynamic_debug::Callsite,
    name: &str,
    args: core::fmt::Arguments<'_>,
) {
    use core::fmt::Write as _;
    let prefix = netdev_prefix(name);
    let parent = !name.is_empty()
        && !name.contains('%')
        && crate::iface::driver_info(name).is_some_and(|(_, _, bus)| !bus.is_empty());
    let _ = if parent {
        writeln!(
            narf_console::PriorityWriter::<7>,
            "{}{prefix}: {args}",
            narf_console::dynamic_debug::Prefix(site)
        )
    } else {
        writeln!(narf_console::PriorityWriter::<7>, "{prefix}: {args}")
    };
}

/// Linux `netdev_dbg(dev, fmt, ...)` under `CONFIG_DYNAMIC_DEBUG`: a
/// dynamic debug callsite, off by default.
#[macro_export]
macro_rules! netdev_dbg {
    ($name:expr, $fmt:literal $($arg:tt)*) => {{
        let site = $crate::__console::__dyndbg_callsite!(
            ::core::option::Option::None,
            ::core::concat!($fmt, "\n")
        );
        if site.enabled() {
            $crate::netdev_printk::__netdev_dbg(site, $name, ::core::format_args!($fmt $($arg)*));
        }
    }};
}

/// Linux `netif_level(level, priv, type, dev, fmt, ...)`: print at
/// `level` when `msg_enable` has the `type` class (`drv`, `probe`,
/// `link`, … as in `netif_msg_<type>`), e.g.
/// `netif_info!(msg_enable, link, "eth0", "link up")`.
#[macro_export]
macro_rules! netif_level {
    ($level:ident, $msg_enable:expr, $type:ident, $name:expr, $($arg:tt)*) => {
        $crate::netdev_printk::__netif_level(
            $crate::netdev_printk::Level::$level,
            $crate::netdev_printk::__netif_msg_bit(stringify!($type)),
            $msg_enable,
            $name,
            format_args!($($arg)*),
        )
    };
}
/// Linux `netif_err(priv, type, dev, fmt, ...)`.
#[macro_export]
macro_rules! netif_err {
    ($msg_enable:expr, $type:ident, $name:expr, $($arg:tt)*) => {
        $crate::netif_level!(Err, $msg_enable, $type, $name, $($arg)*)
    };
}
/// Linux `netif_warn(priv, type, dev, fmt, ...)`.
#[macro_export]
macro_rules! netif_warn {
    ($msg_enable:expr, $type:ident, $name:expr, $($arg:tt)*) => {
        $crate::netif_level!(Warning, $msg_enable, $type, $name, $($arg)*)
    };
}
/// Linux `netif_info(priv, type, dev, fmt, ...)`.
#[macro_export]
macro_rules! netif_info {
    ($msg_enable:expr, $type:ident, $name:expr, $($arg:tt)*) => {
        $crate::netif_level!(Info, $msg_enable, $type, $name, $($arg)*)
    };
}
/// Linux `netif_dbg(priv, type, dev, fmt, ...)` under
/// `CONFIG_DYNAMIC_DEBUG`: a [`netdev_dbg!`](crate::netdev_dbg) callsite
/// that also needs the `type` class in `msg_enable`.
#[macro_export]
macro_rules! netif_dbg {
    ($msg_enable:expr, $type:ident, $name:expr, $fmt:literal $($arg:tt)*) => {
        if $msg_enable & $crate::netdev_printk::__netif_msg_bit(stringify!($type)) != 0 {
            $crate::netdev_dbg!($name, $fmt $($arg)*);
        }
    };
}

/// The `NETIF_MSG_*` bit of a `netif_msg_<type>` class name (0 for an
/// unknown one, which never prints).
#[doc(hidden)]
pub const fn __netif_msg_bit(class: &str) -> u32 {
    let b = class.as_bytes();
    const fn eq(a: &[u8], b: &[u8]) -> bool {
        if a.len() != b.len() {
            return false;
        }
        let mut i = 0;
        while i < a.len() {
            if a[i] != b[i] {
                return false;
            }
            i += 1;
        }
        true
    }
    const NAMES: [(&str, u32); 15] = [
        ("drv", NETIF_MSG_DRV),
        ("probe", NETIF_MSG_PROBE),
        ("link", NETIF_MSG_LINK),
        ("timer", NETIF_MSG_TIMER),
        ("ifdown", NETIF_MSG_IFDOWN),
        ("ifup", NETIF_MSG_IFUP),
        ("rx_err", NETIF_MSG_RX_ERR),
        ("tx_err", NETIF_MSG_TX_ERR),
        ("tx_queued", NETIF_MSG_TX_QUEUED),
        ("intr", NETIF_MSG_INTR),
        ("tx_done", NETIF_MSG_TX_DONE),
        ("rx_status", NETIF_MSG_RX_STATUS),
        ("pktdata", NETIF_MSG_PKTDATA),
        ("hw", NETIF_MSG_HW),
        ("wol", NETIF_MSG_WOL),
    ];
    let mut i = 0;
    while i < NAMES.len() {
        if eq(NAMES[i].0.as_bytes(), b) {
            return NAMES[i].1;
        }
        i += 1;
    }
    0
}

#[doc(hidden)]
pub fn __netif_level(
    level: Level,
    bit: u32,
    msg_enable: u32,
    name: &str,
    args: core::fmt::Arguments<'_>,
) {
    if msg_enable & bit != 0 {
        netdev_printk(level, name, args);
    }
}
