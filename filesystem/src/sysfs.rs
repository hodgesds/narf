// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors

//! Laptop power-supply/error semantics checked against Linux b90c984d615e8ce2af96f5b1411a962d83fed2ad:
//! drivers/power/supply/power_supply_sysfs.c::power_supply_show_property and
//! fs/sysfs/file.c::sysfs_kf_seq_show/sysfs_kf_read. This is a semantic
//! reference for NARF-owned kobjects and fallible attributes; no C is copied.
//!
//! `SysFs` — Linux-shaped `/sys` kobject hierarchy.
//!
//! Implements the kobject tree that gives userspace a structured view of
//! the kernel's device/driver model.  Mounts at `/sys`.
//!
//! Linux references:
//!   `lib/kobject.c`               — kobject lifecycle, path helpers (6.9)
//!   `lib/kobject_uevent.c`        — uevent emit path (6.9)
//!   `fs/sysfs/`                   — VFS glue
//!   `Documentation/filesystems/sysfs.rst`
//!
//! # Standard subtrees
//!
//! ```text
//! /sys/
//!   class/
//!     block/<dev>/  ← one per registered block device
//!     input/<eventN>/ ← one per registered input device
//!     net/<iface>/  ← one per registered net interface
//!     tty/          ← stub
//!   devices/        ← canonical hardware and virtual device kobjects
//!   block/          ← flat view of block devices
//!   bus/
//!     pci/
//!       devices/    ← every enumerated PCIe function
//!   firmware/
//!     acpi/         ← stub (ACPI tables: Stage 4+)
//!   kernel/
//!     uevent_seqnum ← current seqnum
//! ```
//!
//! # Design notes
//!
//! The kobject tree is represented as `Arc<Kobject>` nodes in a
//! parent→children `Vec`.  Attributes are `fn() -> String` function
//! pointers stored by `&'static str` key in a `BTreeMap`.
//!
//! The FS side (`SysFs` / `SysRoot` / `SysKobjDir`) wraps the tree
//! so that `lookup`/`iter` reflect the live kobject graph.  Attr
//! files are wrapped in `SysAttrFile` which calls the show-fn on
//! every read (lazy generation).
//!
//! Net-interface population uses a hook installed by the net subsystem
//! (see `install_net_snapshot_hook`) so this crate does not take a
//! direct dependency on `narf-net`.

extern crate alloc;

pub mod acpi_bus;
#[cfg(target_arch = "aarch64")]
mod arch_topology;
pub mod attr_mode;
pub mod attr_wait;
pub mod bin_ops;
pub mod block_host;
mod block_queue;
#[cfg(target_arch = "x86_64")]
mod cacheinfo;
#[cfg(target_arch = "aarch64")]
mod cacheinfo_arm64;
pub mod class_glue;
mod clocksource;
#[cfg(target_arch = "aarch64")]
mod cpu_arm64;
mod domain_slab;
mod edac;
mod firmware;
pub mod firmware_acpi;
pub mod firmware_attributes;
mod firmware_dt;
mod firmware_efi;
#[cfg(target_arch = "x86_64")]
mod firmware_memmap;
mod hugetlb;
mod hw_random;
pub(crate) mod kernel_irq;
mod ksm;
mod ksysfs;
#[cfg(target_arch = "x86_64")]
mod machinecheck;
mod module_kobj;
mod pci_bus;
pub mod pci_dev;
mod pci_hooks;
mod pci_resource_lines;
mod perf_pmus;
#[cfg(feature = "kernel-test")]
mod published_tests;
mod rcutree;
#[cfg(target_arch = "x86_64")]
mod speculation_control;
#[cfg(target_arch = "x86_64")]
mod vulnerabilities;
#[cfg(target_arch = "aarch64")]
mod vulnerabilities_arm64;
mod zram;
pub use ksysfs::install_fscaps_hook;
pub use module_kobj::{
    __forget_builtin_module_for_test, add_builtin_param, add_builtin_param_rw, add_core_param_rw,
    cmdline_param_values, find_module_kobject, is_builtin_module, module_kobject, param_bool_text,
    param_set_bool, param_set_int, param_set_ulong, remove_module_kobject,
};
pub use pci_hooks::{install_pci_function_hook, PciFunctionHook};
pub use perf_pmus::publish_perf_pmu;

use crate::tcb_map::{ArenaString, TcbMap};
use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::fmt;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use core::task::{Poll, Waker};
use narf_lib::sync::{lock_with_spare, shared_arc, IrqSafeSpinLock};
use narf_lib::tcb_arena::TcbVec;
use narf_lib::tcb_map::TcbChunks;

use narf_lib::cpumask::CpuMask;
use narf_lib::readiness::Readiness;
use narf_lib::smp;
use narf_scheduler::callback_gate::{may_wait, CallbackGate};

use crate::published;
use crate::uevent::UeventAction;
use crate::writeback::NodeStat;
use crate::{DirEntry, DirOps, FileOps, FileType, FsError, FsFuture, FsInstance, Mode, Stat};

// ── NUMA topology weak hooks ──────────────────────────────────────────
//
// `/sys/devices/system/node/` needs the SRAT/SLIT topology, but taking a
// direct `narf-acpi` dependency here grows the kernel image just enough
// to tip lld's orphan-section placement (the multi-MB DWARF `.debug_*`
// sections then collide with `.boot`'s file range at link time). The
// kernel binary (`narf-frame`) — which links narf-acpi anyway — provides
// these `#[no_mangle]` shims; host unit-test builds that exercise sysfs
// directly fall back to the single-node defaults below.
extern "Rust" {
    fn narf_numa_node_count() -> u32;
    fn narf_node_distance(from: u32, to: u32) -> u32;
    fn narf_cpu_node_opt(cpu: u32) -> u32;
    static __build_id_note_start: u8;
    static __build_id_note_end: u8;
}

#[inline]
fn numa_node_count() -> u32 {
    // SAFETY: narf-frame provides the definition; weak-linked elsewhere.
    let n = unsafe { narf_numa_node_count() };
    n.max(1)
}

/// Nodes with at least one CPU in their proximity domain
/// (Linux `node_states[N_CPU]`, `/sys/devices/system/node/has_cpu`).
fn numa_has_cpu_mask() -> u64 {
    let mut mask = 0u64;
    for node in 0..narf_memory::FRAME_MAX_NUMA_NODES as u32 {
        if node_cpulist_string(node) != "\n" {
            mask |= 1u64 << node;
        }
    }
    mask
}

/// Nodes with memory online (Linux `node_states[N_MEMORY]`,
/// `has_memory`): the online set, plus node 0 on a firmware-less
/// single-node machine whose allocator reports no online mask yet.
fn numa_has_memory_mask() -> u64 {
    let mask = narf_memory::online_node_mask();
    if mask == 0 {
        1
    } else {
        mask
    }
}

fn numa_online_list() -> String {
    let mask = narf_memory::online_node_mask();
    let mut out = String::new();
    let mut node = 0u32;
    let mut first = true;
    while node < narf_memory::FRAME_MAX_NUMA_NODES as u32 {
        if (mask >> node) & 1 == 0 {
            node += 1;
            continue;
        }
        let start = node;
        while node + 1 < narf_memory::FRAME_MAX_NUMA_NODES as u32 && (mask >> (node + 1)) & 1 != 0 {
            node += 1;
        }
        if !first {
            out.push(',');
        }
        first = false;
        if start == node {
            out.push_str(&format!("{start}"));
        } else {
            out.push_str(&format!("{start}-{node}"));
        }
        node += 1;
    }
    if first {
        out.push('0');
    }
    out.push('\n');
    out
}

fn node_mask_list(mask: u64) -> String {
    bitmap_list(mask, narf_memory::FRAME_MAX_NUMA_NODES)
}

/// `"%*pbl\n"` of a CPU mask over `bits` CPUs (`nr_cpu_ids`).
fn cpu_list(mask: &CpuMask, bits: usize) -> String {
    format!("{}\n", mask.below(bits).list())
}

fn bitmap_list(mask: u64, bits: usize) -> String {
    let mut out = String::new();
    let mut bit = 0usize;
    let mut first = true;
    while bit < bits {
        if mask & (1u64 << bit) == 0 {
            bit += 1;
            continue;
        }
        let start = bit;
        while bit + 1 < bits && mask & (1u64 << (bit + 1)) != 0 {
            bit += 1;
        }
        if !first {
            out.push(',');
        }
        first = false;
        if start == bit {
            out.push_str(&format!("{start}"));
        } else {
            out.push_str(&format!("{start}-{bit}"));
        }
        bit += 1;
    }
    out.push('\n');
    out
}

#[inline]
fn node_distance(from: u32, to: u32) -> u8 {
    // SAFETY: narf-frame provides the definition.
    let d = unsafe { narf_node_distance(from, to) };
    if d == 0 {
        if from == to {
            10
        } else {
            20
        }
    } else {
        d as u8
    }
}

/// CPU's NUMA node, or `None` when it has no SRAT proximity entry.
#[inline]
fn cpu_node(cpu: u32) -> Option<u32> {
    // SAFETY: narf-frame provides the definition.
    let n = unsafe { narf_cpu_node_opt(cpu) };
    if n == u32::MAX {
        None
    } else {
        Some(n)
    }
}

/// Effective CPU membership for Linux's node sysfs ABI.
///
/// Firmware-less single-node machines still have every online CPU in node 0
/// on Linux. Preserve `None` on multi-node systems, where guessing would
/// fabricate proximity.
#[inline]
fn sysfs_cpu_node(cpu: u32) -> Option<u32> {
    cpu_node(cpu).or_else(|| (numa_node_count() == 1).then_some(0))
}

/// Read the linker-generated GNU build-ID note exactly as Linux exposes it
/// through `/sys/kernel/notes`.
fn kernel_notes_read(offset: usize, buf: &mut [u8]) -> usize {
    let start = core::ptr::addr_of!(__build_id_note_start) as usize;
    let end = core::ptr::addr_of!(__build_id_note_end) as usize;
    let len = end.saturating_sub(start);
    if offset >= len {
        return 0;
    }
    let count = buf.len().min(len - offset);
    // SAFETY: the linker symbols delimit the retained, immutable
    // `.note.gnu.build-id` bytes inside the kernel's mapped rodata.
    let source = unsafe { core::slice::from_raw_parts((start + offset) as *const u8, count) };
    buf[..count].copy_from_slice(source);
    count
}

// ── Attr function types ───────────────────────────────────────────────

/// Attribute show function: called on every read, returns a `String`.
/// Using `Arc<dyn Fn>` rather than a bare `fn()` so that drivers can
/// capture device-specific state (e.g. capacity from a block device)
/// without needing a global registry.
/// Linux ref: `struct attribute / show` (include/linux/sysfs.h:24).
pub type AttrShow = Arc<dyn Fn() -> String + Send + Sync>;
type FallibleAttrShow = Arc<dyn Fn() -> Result<String, FsError> + Send + Sync>;

/// Attribute store (write) function for writable sysfs files.
/// Called with the raw user-supplied bytes; returns
/// `Err(FsError::InvalidData)` for malformed input.
/// Linux ref: `struct attribute / store` (include/linux/sysfs.h:26).
pub type AttrStore = Arc<dyn Fn(&[u8]) -> Result<(), crate::FsError> + Send + Sync>;

/// Binary-attribute read function: called with `(offset, buf)`.
/// Returns the number of bytes written.
/// Linux ref: `struct bin_attribute / read` (include/linux/sysfs.h:68).
/// Boxed rather than a bare `fn` so a binary attribute can CAPTURE the
/// state it renders. A plain fn pointer forced every bin attr to read from
/// globals, which made per-device blobs (e.g. a DRM card's PCI config space,
/// whose ids differ per card) impossible to express without one
/// monomorphized function per device index.
pub type BinAttrRead = Arc<dyn Fn(usize, &mut [u8]) -> usize + Send + Sync>;

// ── Net interface snapshot hook ───────────────────────────────────────

/// Snapshot of one net interface's key fields.  Returned by the hook
/// so sysfs doesn't need to take a hard dep on `narf-net`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum NetDuplex {
    Half,
    Full,
}

/// Authoritative PCI parent for a hardware-backed network interface. The
/// cross-crate adapter builds this from the bus registry; sysfs never guesses
/// a slot or PCI identity.
#[derive(Clone, Debug, Default)]
pub struct NetPciParent {
    pub segment: u16,
    pub bus: u8,
    pub device: u8,
    pub function: u8,
    pub vendor_id: u16,
    pub device_id: u16,
    pub subsystem_vendor_id: u16,
    pub subsystem_device_id: u16,
    pub class: u32,
    pub driver: String,
}

#[derive(Clone, Debug, Default)]
pub struct NetIfaceStats {
    pub rx_packets: u64,
    pub tx_packets: u64,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub rx_errors: u64,
    pub tx_errors: u64,
    pub rx_dropped: u64,
    pub tx_dropped: u64,
    pub multicast: u64,
    pub collisions: u64,
    pub rx_length_errors: u64,
    pub rx_over_errors: u64,
    pub rx_crc_errors: u64,
    pub rx_frame_errors: u64,
    pub rx_fifo_errors: u64,
    pub rx_missed_errors: u64,
    pub tx_aborted_errors: u64,
    pub tx_carrier_errors: u64,
    pub tx_fifo_errors: u64,
    pub tx_heartbeat_errors: u64,
    pub tx_window_errors: u64,
    pub rx_compressed: u64,
    pub tx_compressed: u64,
    pub rx_nohandler: u64,
}

#[derive(Clone, Debug, Default)]
pub struct NetIfaceInfo {
    /// The net stack's own name of the device. It never changes, and the stack's
    /// hooks and events call the device by it.
    pub key: String,
    /// The network namespace of the device; 0 is the initial one.
    pub net_ns: u64,
    /// The name that programs see.
    pub name: String,
    pub mac: [u8; 6],
    pub mtu: u32,
    /// Administrative IFF_UP state.
    pub link_up: bool,
    /// Physical carrier state reported by the driver.
    pub carrier: bool,
    /// The ifindex rtnetlink reports for this device (`lo` is 1), a number of its
    /// network namespace.
    pub ifindex: u32,
    /// Loopback (`ARPHRD_LOOPBACK`) rather than what `link` says.
    pub loopback: bool,
    pub link: NetLinkType,
    /// `dev->promiscuity != 0`: `IFF_PROMISC` is set in `dev->flags`.
    pub promisc: bool,
    /// `dev->allmulti != 0`: `IFF_ALLMULTI` is set in `dev->flags`.
    pub allmulti: bool,
    pub name_assign_type: u8,
    pub addr_assign_type: u8,
    pub dev_id: u32,
    pub dev_port: u32,
    pub link_mode: u8,
    pub netdev_group: u32,
    pub dormant: bool,
    pub testing: bool,
    pub carrier_changes: u32,
    pub carrier_up_count: u32,
    pub carrier_down_count: u32,
    pub speed_mbps: Option<u32>,
    pub duplex: Option<NetDuplex>,
    pub ifalias: String,
    pub tx_queue_len: u32,
    pub gro_flush_timeout_ns: u64,
    pub napi_defer_hard_irqs: u32,
    pub proto_down: bool,
    pub threaded: bool,
    pub is_wireless: bool,
    pub stats: NetIfaceStats,
    pub pci_parent: Option<NetPciParent>,
}

/// What kind of link an interface is. The default is Ethernet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NetLinkType {
    /// `dev->type`, one of `ARPHRD_*`.
    pub arphrd: u16,
    pub addr_len: u8,
    /// `dev->flags` of a device that is down.
    pub flags: u32,
}

impl Default for NetLinkType {
    /// `ether_setup`: `IFF_BROADCAST` and `IFF_MULTICAST`.
    fn default() -> Self {
        Self {
            arphrd: 1,
            addr_len: 6,
            flags: IFF_BROADCAST | 0x1000,
        }
    }
}

const IFF_BROADCAST: u32 = 0x2;

/// `sysfs_format_mac` of an address that `link` says the length of.
fn format_mac(addr: [u8; 6], link: NetLinkType) -> String {
    let mut text = String::new();
    for at in 0..usize::from(link.addr_len) {
        let colon = if at == 0 { "" } else { ":" };
        text.push_str(&format!("{colon}{:02x}", addr.get(at).unwrap_or(&0)));
    }
    text.push('\n');
    text
}

/// Hook type: the interface of a [`NetIfaceInfo::key`].
type NetDeviceFn = fn(&str) -> Option<NetIfaceInfo>;

static NET_DEVICE_HOOK: IrqSafeSpinLock<Option<NetDeviceFn>> = IrqSafeSpinLock::new(None);

/// Install the hook that tells of one interface by its [`NetIfaceInfo::key`],
/// after [`install_net_snapshot_hook`]; without it all are asked for.
pub fn install_net_device_hook(f: NetDeviceFn) {
    *NET_DEVICE_HOOK.lock() = Some(f);
}

/// The current snapshot of the interface that the net stack calls `key`, so
/// attributes read live state (link up/down, MTU) rather than whatever held when
/// sysfs was populated.
fn net_snapshot(key: &str) -> Option<NetIfaceInfo> {
    let hook = *NET_DEVICE_HOOK.lock();
    match hook {
        Some(hook) => hook(key),
        None => net_snapshots().into_iter().find(|info| info.key == key),
    }
}

/// `dev_get_iflink` of the interface of a [`NetIfaceInfo::key`].
type NetIflinkFn = fn(&str) -> Option<u32>;

static NET_IFLINK_HOOK: IrqSafeSpinLock<Option<NetIflinkFn>> = IrqSafeSpinLock::new(None);

/// Install the hook for `iflink`, after [`install_net_snapshot_hook`]: the number, in
/// the namespace that it is in, of the device that an interface is stacked on, else
/// the interface's own. Without it, or for an interface that it does not know, that is
/// [`NetIfaceInfo::ifindex`].
pub fn install_net_iflink_hook(f: NetIflinkFn) {
    *NET_IFLINK_HOOK.lock() = Some(f);
}

/// Hook type: returns a Vec of `NetIfaceInfo` for all registered interfaces.
type NetSnapshotFn = fn() -> Vec<NetIfaceInfo>;

static NET_SNAPSHOT_HOOK: AtomicUsize = AtomicUsize::new(0);

/// Install the net-interface snapshot hook.  Called by the net subsystem
/// at boot before sysfs `populate_all()` runs.
pub fn install_net_snapshot_hook(f: NetSnapshotFn) {
    // Those tell of the devices of the hook before.
    *NET_DEVICE_HOOK.lock() = None;
    *NET_IFLINK_HOOK.lock() = None;
    NET_SNAPSHOT_HOOK.store(f as usize, Ordering::Release);
}

/// SR-IOV admin hook: `(segment, bus, device, function, set)` —
/// `set: None` reads the PF netdev's enabled VF count, `Some(n)`
/// enables `n` VFs (0 disables). `None` back means no netdev is
/// bound to that function (the sysfs show then falls back to the
/// capability's NumVFs, the store answers EOPNOTSUPP); `Some(Err)`
/// is the driver's errno. Installed by frame, which resolves the
/// function to its netdev — this crate keeps no `narf-net` dep,
/// the `install_net_snapshot_hook` shape.
pub type SriovFn = fn(u16, u8, u8, u8, Option<u16>) -> Option<Result<u16, i32>>;

static SRIOV_HOOK: AtomicUsize = AtomicUsize::new(0);

/// Install the SR-IOV admin hook. Called by frame at boot.
pub fn install_sriov_hook(f: SriovFn) {
    SRIOV_HOOK.store(f as usize, Ordering::Release);
}

pub(crate) fn sriov_hook(
    segment: u16,
    bus: u8,
    device: u8,
    function: u8,
    set: Option<u16>,
) -> Option<Result<u16, i32>> {
    let ptr = SRIOV_HOOK.load(Ordering::Acquire);
    if ptr == 0 {
        return None;
    }
    // SAFETY: ptr was stored via SRIOV_HOOK, which only accepts
    // function pointers matching the SriovFn signature.
    let f: SriovFn = unsafe { core::mem::transmute(ptr) };
    f(segment, bus, device, function, set)
}

fn net_snapshots() -> Vec<NetIfaceInfo> {
    let ptr = NET_SNAPSHOT_HOOK.load(Ordering::Acquire);
    if ptr == 0 {
        return Vec::new();
    }
    // SAFETY: ptr was stored via NET_SNAPSHOT_HOOK which only accepts function pointers
    // matching the NetSnapshotFn signature; non-zero check above ensures it is valid.
    // SAFETY: Valid memory or trusted environment
    let f: NetSnapshotFn = unsafe { core::mem::transmute(ptr) };
    f()
}

fn net_stat_value(stats: &NetIfaceStats, name: &str) -> u64 {
    match name {
        "rx_packets" => stats.rx_packets,
        "tx_packets" => stats.tx_packets,
        "rx_bytes" => stats.rx_bytes,
        "tx_bytes" => stats.tx_bytes,
        "rx_errors" => stats.rx_errors,
        "tx_errors" => stats.tx_errors,
        "rx_dropped" => stats.rx_dropped,
        "tx_dropped" => stats.tx_dropped,
        "multicast" => stats.multicast,
        "collisions" => stats.collisions,
        "rx_length_errors" => stats.rx_length_errors,
        "rx_over_errors" => stats.rx_over_errors,
        "rx_crc_errors" => stats.rx_crc_errors,
        "rx_frame_errors" => stats.rx_frame_errors,
        "rx_fifo_errors" => stats.rx_fifo_errors,
        "rx_missed_errors" => stats.rx_missed_errors,
        "tx_aborted_errors" => stats.tx_aborted_errors,
        "tx_carrier_errors" => stats.tx_carrier_errors,
        "tx_fifo_errors" => stats.tx_fifo_errors,
        "tx_heartbeat_errors" => stats.tx_heartbeat_errors,
        "tx_window_errors" => stats.tx_window_errors,
        "rx_compressed" => stats.rx_compressed,
        "tx_compressed" => stats.tx_compressed,
        "rx_nohandler" => stats.rx_nohandler,
        _ => 0,
    }
}

// ── Kobject ───────────────────────────────────────────────────────────

/// One node in the kobject hierarchy.
///
/// Linux ref: `struct kobject` (include/linux/kobject.h:64 in 6.9).
pub struct Kobject {
    /// Node name (single path component, no slashes).
    name: ArenaString,
    /// The directory's kernfs node id, which is its `st_ino`.
    ino: u64,
    /// Kernfs ids of this directory's attribute and symlink nodes, keyed
    /// by entry name. Each is assigned from the same id space on first
    /// lookup and kept for the life of the kobject.
    node_inos: IrqSafeSpinLock<TcbMap<ArenaString, u64>>,
    /// Strong reference to parent so we can compute the full path.
    /// `None` for the tree root.
    parent: Option<Arc<Kobject>>,
    /// Direct children.
    children: IrqSafeSpinLock<TcbVec<Arc<Kobject>>>,
    /// Text attribute files (`show` callbacks).
    attrs: IrqSafeSpinLock<TcbMap<&'static str, FallibleAttrShow>>,
    /// Lazily allocated kernfs notification state, shared by all opens of an
    /// attribute. The observed event is separate in each `SysAttrFile`.
    attr_events: IrqSafeSpinLock<TcbMap<&'static str, Arc<AttrEvents>>>,
    /// Write callbacks for read-write attributes.
    /// Linux ref: `struct attribute / store` (include/linux/sysfs.h:26).
    store_attrs: IrqSafeSpinLock<TcbMap<&'static str, AttrStore>>,
    /// Binary attribute files.
    bin_attrs: IrqSafeSpinLock<TcbMap<&'static str, BinAttrRead>>,
    /// The `mode` an attribute was declared with, where it is not the
    /// default (0444, or 0644 with a store; 0444 for a binary one) — a
    /// root-only 0400 one, say. Linux ref: `struct attribute::mode`.
    modes: IrqSafeSpinLock<TcbMap<&'static str, u16>>,
    /// Attributes whose show callback changes something
    /// ([`kobject_add_read_effect_attr`]).
    read_effects: IrqSafeSpinLock<TcbMap<&'static str, FallibleAttrShow>>,
    /// `bin_attribute::size` of a binary attribute that has one (its
    /// `st_size`; 0 when absent).
    bin_sizes: IrqSafeSpinLock<TcbMap<&'static str, u64>>,
    /// Symlink children: name → target path (verbatim, as `readlink`
    /// returns it). udev relies on `subsystem`/`device`/`driver` links and
    /// the `/sys/dev/char/<maj>:<min>` layout.
    symlinks: IrqSafeSpinLock<TcbMap<ArenaString, ArenaString>>,
    /// `kernfs_node::ns` of a network device's directory: the network namespace
    /// whose sysfs has it. `None` is in every sysfs.
    net_ns: Option<u64>,
    /// The symlinks to such directories, by the namespace and the name.
    net_symlinks: IrqSafeSpinLock<TcbMap<(u64, ArenaString), NetSymlink>>,
    /// The attributes that every network namespace has for itself.
    net_attrs: IrqSafeSpinLock<TcbMap<&'static str, NetAttr>>,
    /// `kernfs_node::active` of the files that were used: who is in a callback of
    /// the file, for its removal to wait for.
    gates: IrqSafeSpinLock<TcbMap<ArenaString, Arc<CallbackGate>>>,
    /// `KERNFS_REMOVING`: the directory is out of the tree. Set for good.
    removed: AtomicBool,
    /// Programs mapped files of this directory (`kernfs_open_node::nr_mmapped`).
    mapped: AtomicBool,
}

/// A symlink to a network device's directory.
#[derive(Clone, Debug)]
struct NetSymlink {
    target: ArenaString,
    /// Its `st_ino`.
    ino: u64,
}

/// `show` and `store` of an attribute by the network namespace whose sysfs the
/// file is in (`netdev_class_create_file_ns`).
#[derive(Clone, Copy, Debug)]
struct NetAttr {
    show: NetAttrShow,
    store: NetAttrStore,
}

type NetAttrShow = fn(u64) -> String;
type NetAttrStore = fn(u64, &[u8]) -> Result<(), FsError>;

impl fmt::Debug for Kobject {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Kobject")
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

impl Kobject {
    /// Create a root kobject (no parent).
    pub fn new_root(name: impl Into<String>) -> Arc<Self> {
        let name: String = name.into();
        shared_arc(Self {
            name: ArenaString::copy_from_str(&name),
            // `kernfs_create_root`: the root is the first node of its
            // hierarchy, id 1.
            ino: SYSFS_ROOT_INO,
            node_inos: IrqSafeSpinLock::new(TcbMap::new()),
            parent: None,
            children: IrqSafeSpinLock::new(TcbVec::new()),
            attrs: IrqSafeSpinLock::new(TcbMap::new()),
            attr_events: IrqSafeSpinLock::new(TcbMap::new()),
            store_attrs: IrqSafeSpinLock::new(TcbMap::new()),
            bin_attrs: IrqSafeSpinLock::new(TcbMap::new()),
            modes: IrqSafeSpinLock::new(TcbMap::new()),
            read_effects: IrqSafeSpinLock::new(TcbMap::new()),
            bin_sizes: IrqSafeSpinLock::new(TcbMap::new()),
            symlinks: IrqSafeSpinLock::new(TcbMap::new()),
            net_ns: None,
            net_symlinks: IrqSafeSpinLock::new(TcbMap::new()),
            net_attrs: IrqSafeSpinLock::new(TcbMap::new()),
            gates: IrqSafeSpinLock::new(TcbMap::new()),
            removed: AtomicBool::new(false),
            mapped: AtomicBool::new(false),
        })
    }

    /// Create a child kobject attached to `parent`.
    /// Linux ref: `kobject_add_internal` (lib/kobject.c:193).
    pub fn new_child(parent: Arc<Kobject>, name: impl Into<String>) -> Arc<Self> {
        Self::new_child_in(parent, name, None)
    }

    /// [`Self::new_child`] for the sysfs of one network namespace
    /// (`kobject_namespace`).
    fn new_child_in(
        parent: Arc<Kobject>,
        name: impl Into<String>,
        net_ns: Option<u64>,
    ) -> Arc<Self> {
        let name: String = name.into();
        let child = shared_arc(Self {
            name: ArenaString::copy_from_str(&name),
            ino: kernfs_next_ino(),
            node_inos: IrqSafeSpinLock::new(TcbMap::new()),
            parent: Some(parent.clone()),
            children: IrqSafeSpinLock::new(TcbVec::new()),
            attrs: IrqSafeSpinLock::new(TcbMap::new()),
            attr_events: IrqSafeSpinLock::new(TcbMap::new()),
            store_attrs: IrqSafeSpinLock::new(TcbMap::new()),
            bin_attrs: IrqSafeSpinLock::new(TcbMap::new()),
            modes: IrqSafeSpinLock::new(TcbMap::new()),
            read_effects: IrqSafeSpinLock::new(TcbMap::new()),
            bin_sizes: IrqSafeSpinLock::new(TcbMap::new()),
            symlinks: IrqSafeSpinLock::new(TcbMap::new()),
            net_ns,
            net_symlinks: IrqSafeSpinLock::new(TcbMap::new()),
            net_attrs: IrqSafeSpinLock::new(TcbMap::new()),
            gates: IrqSafeSpinLock::new(TcbMap::new()),
            removed: AtomicBool::new(false),
            mapped: AtomicBool::new(false),
        });
        lock_with_spare(|| parent.children.lock(), 1).push(child.clone());
        // Either this sees that the parent is gone, or its removal sees the child.
        if parent.removed.load(Ordering::Acquire) {
            child.close_files();
        }
        child
    }

    /// Return the name of this kobject.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The kobject directory's `st_ino` (its kernfs node id).
    pub fn ino(&self) -> u64 {
        self.ino
    }

    /// `st_ino` of the attribute or symlink `name` in this directory:
    /// assigned on first lookup, then fixed for the life of the kobject.
    pub fn node_ino(&self, name: &str) -> u64 {
        let mut map = self.node_inos.lock();
        if let Some(&ino) = map.get(name) {
            return ino;
        }
        let ino = kernfs_next_ino();
        map.insert(ArenaString::copy_from_str(name), ino);
        ino
    }

    /// Compute the absolute sysfs path for this kobject (e.g.
    /// `/sys/class/net/eth0`).
    /// Linux ref: `kobject_get_path` (lib/kobject.c:110).
    pub fn path(&self) -> String {
        let mut parts: Vec<String> = Vec::new();
        parts.push(String::from(self.name.as_str()));
        let mut p_opt = self.parent.clone();
        let mut depth = 0;
        while let Some(par) = p_opt {
            if depth >= 64 {
                break;
            }
            depth += 1;
            parts.push(String::from(par.name.as_str()));
            p_opt = par.parent.clone();
        }
        parts.reverse();
        let mut path = String::from("/sys");
        for part in &parts {
            // The singleton mounted sysfs root is name-less: `/sys` is the
            // mount point, not a kobject component.  Keep named standalone
            // roots useful for tests and out-of-tree projections.
            if part.is_empty() {
                continue;
            }
            path.push('/');
            path.push_str(part);
        }
        path
    }

    /// Whether the sysfs of network namespace `net_ns` has this directory
    /// (`kernfs_ns_enabled`).
    fn is_in(&self, net_ns: u64) -> bool {
        self.net_ns.is_none_or(|of| of == net_ns)
    }

    /// List child names, as the initial network namespace has them.
    pub fn child_names(&self) -> Vec<String> {
        self.child_names_in(0)
    }

    /// The children there are now.
    /// In pieces, as many ask with a spinlock held.
    fn children_now(&self) -> TcbChunks<Arc<Kobject>> {
        self.children.lock().iter().cloned().collect()
    }

    fn child_names_in(&self, net_ns: u64) -> Vec<String> {
        narf_lib::sync::snapshot_pre_reserved(
            || self.children.lock(),
            |children| children.len(),
            |children, names| {
                let here = children.iter().filter(|c| c.is_in(net_ns));
                names.extend(here.map(|c| String::from(c.name.as_str())));
            },
        )
    }

    /// Look up a child by name, as the initial network namespace has them.
    pub fn get_child(&self, name: &str) -> Option<Arc<Kobject>> {
        self.get_child_in(name, 0)
    }

    fn get_child_in(&self, name: &str, net_ns: u64) -> Option<Arc<Kobject>> {
        self.children
            .lock()
            .iter()
            .find(|c| c.name.as_str() == name && c.is_in(net_ns))
            .cloned()
    }

    /// Remove a direct child by name. Dynamic kernel subsystems use this
    /// when their backing object is finally reclaimed. Waits for the callbacks
    /// below it, as [`kobject_remove_attr`] does.
    pub fn remove_child(&self, name: &str) -> bool {
        self.remove_child_in(name, 0)
    }

    fn remove_child_in(&self, name: &str, net_ns: u64) -> bool {
        let mut children = self.children.lock();
        let index = children
            .iter()
            .position(|child| child.name.as_str() == name && child.is_in(net_ns));
        let Some(index) = index else {
            return false;
        };
        let child = children.swap_remove(index);
        // Its callbacks hold a driver's own objects, whose drop may come back
        // here: not with the lock held.
        drop(children);
        child.close_files();
        if !child.drain() && !may_wait() {
            UNSETTLED.lock().push(Arc::downgrade(&child));
        }
        drop(child);
        true
    }

    /// Run `call`, a callback of the file `name`, unless the file is gone. Its
    /// removal waits until the run is over (`kernfs_get_active`).
    fn active<R>(&self, name: &str, call: impl FnOnce() -> R) -> Option<R> {
        let gate = {
            let mut gates = self.gates.lock();
            // `close_files` sets it before it closes the gates that are there.
            if self.removed.load(Ordering::Acquire) {
                return None;
            }
            let name = ArenaString::copy_from_str(name);
            gates
                .get_or_insert_with(name, || shared_arc(CallbackGate::new()))
                .clone()
        };
        gate.run(call)
    }

    /// `kernfs_remove` of the file `name`, whose callbacks are out of the tables:
    /// none begins any more, and none still runs when this returns but the
    /// caller's own, if the caller may wait for them
    /// ([`CallbackGate::close_and_wait`]).
    fn drain_file(&self, name: &str) {
        let gate = {
            let mut gates = self.gates.lock();
            // `drain` goes through those of a removed directory.
            if self.removed.load(Ordering::Acquire) {
                gates.get(name).cloned()
            } else {
                gates.remove(name)
            }
        };
        if let Some(gate) = gate {
            gate.close_and_wait();
        }
    }

    /// The first half of `__kernfs_remove` of this directory: let no callback of
    /// a file here or below begin any more.
    fn close_files(&self) {
        // One directory after the other, as `kernfs_next_descendant_post` does,
        // and not one stack frame for each level.
        let mut below = Vec::new();
        self.close_own_files(&mut below);
        while let Some(dir) = below.pop() {
            dir.close_own_files(&mut below);
        }
    }

    /// [`Self::close_files`] of this directory alone. Its children go to `below`.
    fn close_own_files(&self, below: &mut Vec<Arc<Kobject>>) {
        self.removed.store(true, Ordering::Release);
        for gate in self.gates.lock().values() {
            gate.close();
        }
        self.for_children(|child| below.push(child.clone()));
    }

    /// The second half (`kernfs_drain`): wait for the callbacks that run, let go
    /// of what the binary files hold, and take the files' pages from the programs
    /// that mapped them. False if a callback still runs, other than the caller's
    /// own.
    fn drain(self: &Arc<Self>) -> bool {
        let mut over = true;
        let mut next = 0;
        loop {
            // None comes or goes: the directory is removed.
            let gate = self.gates.lock().values().nth(next).cloned();
            let Some(gate) = gate else { break };
            over &= gate.close_and_wait();
            next += 1;
        }
        bin_ops::clear_all(self);
        if self.mapped.load(Ordering::Acquire) {
            for attr_name in self.bin_attr_names() {
                let kobj = self.clone();
                // An address space that is gone meanwhile has no mapping either.
                let _ = crate::unmap_mapping_range(&SysBinAttrFile { kobj, attr_name }, 0);
            }
        }
        self.for_children(|child| over &= child.drain());
        over
    }

    /// Call `f` for each child, with no lock held.
    fn for_children(&self, mut f: impl FnMut(&Arc<Kobject>)) {
        let mut next = 0;
        loop {
            let child = self.children.lock().get(next).cloned();
            let Some(child) = child else { break };
            f(&child);
            next += 1;
        }
    }

    /// Add (or replace) a symlink child `name` pointing at `target`.
    /// `target` is stored verbatim (relative or absolute); `readlink`
    /// returns it as-is, which is all udev needs (it basenames the result).
    pub fn add_symlink(&self, name: impl Into<String>, target: impl Into<String>) {
        let name: String = name.into();
        let target: String = target.into();
        self.symlinks.lock().insert(
            ArenaString::copy_from_str(&name),
            ArenaString::copy_from_str(&target),
        );
    }

    /// Remove a discovery link when its backing device is unregistered.
    pub fn remove_symlink(&self, name: &str) -> bool {
        self.symlinks.lock().remove(name).is_some() || self.remove_net_symlink(name, 0)
    }

    /// Symlink target for `name`, if any, as the initial network namespace has
    /// them.
    pub fn get_symlink(&self, name: &str) -> Option<String> {
        self.get_symlink_in(name, 0)
    }

    fn get_symlink_in(&self, name: &str, net_ns: u64) -> Option<String> {
        self.symlink_in(name, net_ns)
            .map(|link| String::from(link.target.as_str()))
    }

    /// The link `name` as network namespace `net_ns` has it.
    fn symlink_in(&self, name: &str, net_ns: u64) -> Option<NetSymlink> {
        let target = self.symlinks.lock().get(name).cloned();
        if let Some(target) = target {
            let ino = self.node_ino(name);
            return Some(NetSymlink { target, ino });
        }
        let links = self.net_symlinks.lock();
        links
            .get(&(net_ns, ArenaString::copy_from_str(name)))
            .cloned()
    }

    /// The link of a network device of namespace `net_ns`, in its class.
    fn add_net_symlink(&self, name: &str, net_ns: u64, target: String) {
        let mut links = self.net_symlinks.lock();
        let link =
            links.get_or_insert_with((net_ns, ArenaString::copy_from_str(name)), || NetSymlink {
                target: ArenaString::new(),
                ino: kernfs_next_ino(),
            });
        link.target = ArenaString::copy_from_str(&target);
    }

    /// `show` and `store` of `name`, if every network namespace has its own.
    fn net_attr(&self, name: &str) -> Option<NetAttr> {
        self.net_attrs.lock().get(name).copied()
    }

    fn remove_net_symlink(&self, name: &str, net_ns: u64) -> bool {
        let mut links = self.net_symlinks.lock();
        links
            .remove(&(net_ns, ArenaString::copy_from_str(name)))
            .is_some()
    }

    /// List symlink child names, as the initial network namespace has them.
    pub fn symlink_names(&self) -> Vec<String> {
        self.symlink_names_in(0)
    }

    /// [`Self::symlink_names`] in pieces, for a caller with a spinlock held.
    fn symlinks_now(&self) -> TcbChunks<String> {
        let name = |name: &ArenaString| String::from(name.as_str());
        let mut names: TcbChunks<String> = self.symlinks.lock().keys().map(name).collect();
        let net = self.net_symlinks.lock();
        names.extend(net.keys().filter(|(of, _)| *of == 0).map(|(_, n)| name(n)));
        names
    }

    fn symlink_names_in(&self, net_ns: u64) -> Vec<String> {
        let mut names: Vec<String> = narf_lib::sync::snapshot_pre_reserved(
            || self.symlinks.lock(),
            |links| links.len(),
            |links, names| names.extend(links.keys().map(|n| String::from(n.as_str()))),
        );
        // A device in each namespace has one.
        names.append(&mut narf_lib::sync::snapshot_pre_reserved(
            || self.net_symlinks.lock(),
            |links| links.keys().filter(|(of, _)| *of == net_ns).count(),
            |links, names| {
                let here = links.keys().filter(|(of, _)| *of == net_ns);
                names.extend(here.map(|(_, name)| String::from(name.as_str())));
            },
        ));
        names
    }

    /// List text attribute names.
    pub fn attr_names(&self) -> Vec<&'static str> {
        self.attrs.lock().keys().copied().collect()
    }

    /// List binary attribute names.
    ///
    /// Separate from `attr_names` because the two maps are separate, but BOTH
    /// must reach the VFS: a bin attr that is registered and not enumerated /
    /// looked up is invisible to userspace, and reads of it fail with ENOENT
    /// indistinguishably from never having been registered at all.
    pub fn bin_attr_names(&self) -> Vec<&'static str> {
        self.bin_attrs.lock().keys().copied().collect()
    }

    /// Recover the `&'static str` key of a BINARY attr matching `name`.
    pub fn find_bin_attr_key(&self, name: &str) -> Option<&'static str> {
        self.bin_attrs.lock().keys().copied().find(|&k| k == name)
    }

    /// The `mode` attribute `name` was declared with, when it is not the
    /// default.
    pub fn attr_mode(&self, name: &str) -> Option<u16> {
        self.modes.lock().get(name).copied()
    }

    /// `bin_attribute::size` of binary attribute `name`, when it has one.
    pub fn bin_attr_size(&self, name: &str) -> Option<u64> {
        self.bin_sizes.lock().get(name).copied()
    }

    /// Call the show function for `name` and return its output.
    pub fn attr_show(&self, name: &str) -> Option<String> {
        self.attr_show_result(name).ok()
    }

    /// Render a text attribute, preserving a device read error for the caller.
    pub fn attr_show_result(&self, name: &str) -> Result<String, FsError> {
        if !self.attrs.lock().contains_key(name) {
            return Err(FsError::NotFound);
        }
        let text = self.active(name, || {
            let show = self.attrs.lock().get(name).cloned();
            let show = show.ok_or(FsError::NoDevice)?;
            show()
        });
        text.unwrap_or(Err(FsError::NoDevice))
    }

    /// What the device's `uevent` file says, for an event (`dev_uevent`). Also when
    /// the directory is gone already, as below a USB device that was unplugged:
    /// then it is the device's owner who sends its last event.
    fn uevent_text(&self) -> Option<String> {
        let show = self.attrs.lock().get("uevent").cloned()?;
        let text = self.active("uevent", || show());
        text.unwrap_or_else(|| show()).ok()
    }

    /// Call the store function for `name` with raw user bytes.
    /// Returns `None` if `name` has no store callback (attr is read-only).
    /// Linux ref: `sysfs_kf_write` (fs/sysfs/file.c:160).
    pub fn attr_store(&self, name: &str, data: &[u8]) -> Option<Result<(), crate::FsError>> {
        if !self.attr_is_writable(name) {
            return None;
        }
        let stored = self.active(name, || {
            let store = self.store_attrs.lock().get(name).cloned();
            let store = store.ok_or(FsError::NoDevice)?;
            store(data)
        });
        Some(stored.unwrap_or(Err(FsError::NoDevice)))
    }

    /// True if `name` has a registered store callback (i.e. is writable).
    pub fn attr_is_writable(&self, name: &str) -> bool {
        self.store_attrs.lock().contains_key(name)
    }

    /// Recover the `&'static str` key matching `name` by scanning the
    /// attrs BTreeMap.  Used by VFS lookup so that any attr registered
    /// via `kobject_add_attr` / `kobject_add_writable_attr` is
    /// automatically visible in the VFS without a separate static list.
    pub fn find_attr_key(&self, name: &str) -> Option<&'static str> {
        self.attrs.lock().keys().copied().find(|&k| k == name)
    }

    /// Call the bin-attr read function for `name`. `None` if there is no such
    /// file, or no more.
    pub fn bin_attr_read(&self, name: &str, offset: usize, buf: &mut [u8]) -> Option<usize> {
        self.find_bin_attr_key(name)?;
        // Clone the Arc and DROP the map lock before calling out: a reader
        // that touches sysfs again would otherwise re-enter this
        // non-reentrant lock.
        self.active(name, || {
            let read = self.bin_attrs.lock().get(name).cloned();
            read.map(|read| read(offset, buf))
        })
        .flatten()
    }

    /// True if `name` is a registered text or binary attribute.
    pub fn has_attr(&self, name: &str) -> bool {
        self.attrs.lock().contains_key(name) || self.bin_attrs.lock().contains_key(name)
    }
}

/// Directories that were removed where nobody could wait for their callbacks.
/// Whoever runs one keeps the directory alive.
static UNSETTLED: IrqSafeSpinLock<TcbVec<Weak<Kobject>>> = IrqSafeSpinLock::new(TcbVec::new());

/// For a caller that removes directories with a lock held, which does not wait
/// for their callbacks ([`Kobject::remove_child`]). Make one before the lock is
/// taken. It is then dropped after the lock's guard, and waits.
#[must_use = "it waits when it is dropped"]
#[derive(Debug)]
pub struct SettleRemovals(());

impl SettleRemovals {
    pub fn after_unlock() -> Self {
        Self(())
    }
}

impl Drop for SettleRemovals {
    fn drop(&mut self) {
        // With another lock held the next one waits.
        while may_wait() {
            let removed = UNSETTLED.lock().first().cloned();
            let Some(removed) = removed else { break };
            // Not taken off before: another caller may wait for the same one.
            if let Some(dir) = removed.upgrade() {
                dir.drain();
            }
            UNSETTLED.lock().retain(|dir| !dir.ptr_eq(&removed));
        }
    }
}

// ── Kobject global registry ───────────────────────────────────────────

/// The single sysfs root kobject.
/// Linux: `sysfs_root_kobj` (fs/sysfs/mount.c:43).
static SYSFS_ROOT: IrqSafeSpinLock<Option<Arc<Kobject>>> = IrqSafeSpinLock::new(None);

fn ensure_root() -> Arc<Kobject> {
    let mut g = SYSFS_ROOT.lock();
    if let Some(r) = g.as_ref() {
        return r.clone();
    }
    // `/sys` is the mount point, so its root kobject must not contribute a
    // second `sys` path component.  Device uevents derive DEVPATH by stripping
    // this mount prefix and must therefore become `/devices/...`, never
    // `/sys/devices/...`.
    let root = Kobject::new_root("");
    *g = Some(root.clone());
    root
}

/// Return the sysfs root kobject, creating it lazily on first call.
/// Exposed so out-of-crate bridges (e.g. the DRM sysfs bridge) can root
/// devices under `/sys/devices/...` and hang class symlinks off them,
/// matching Linux's topology.
pub fn get_root() -> Arc<Kobject> {
    ensure_root()
}

/// Return the sysfs root kobject. Used by tests to navigate the tree
/// after `populate_*` calls.
///
/// Returns a clone of the root `Arc<Kobject>`; the root is created
/// lazily on first call (same as `ensure_root`).
pub fn sysfs_root() -> Arc<Kobject> {
    get_root()
}

// ── Driver registration API ───────────────────────────────────────────

/// Register (or return existing) `/sys/class/<class>/` kobject.
/// Linux ref: `class_register` (drivers/base/class.c:219).
pub fn class_register(class: &'static str) -> Arc<Kobject> {
    let root = get_root();
    let class_dir = get_or_create_child(&root, "class");
    get_or_create_child(&class_dir, class)
}

/// Register a device under `/sys/class/<class>/<name>/`.
/// Returns the new (or existing) device kobject.
/// Linux ref: `device_register` → `kobject_add` (drivers/base/core.c:3549).
pub fn class_device_register(class: Arc<Kobject>, name: &str) -> Arc<Kobject> {
    get_or_create_child(&class, name)
}

/// Unregister a device from `/sys/class/<class>/<name>/`: remove the
/// class-directory entry, whether it is the device directory itself
/// (legacy [`class_device_register`] placement) or the link to a
/// device placed elsewhere (`class_glue` placement). Returns whether
/// an entry was removed; unregistering twice is a no-op `false`, so
/// teardown paths need no presence check. The device kobject itself
/// survives in any `Arc` a reader still holds — only its sysfs name
/// goes away, as in Linux.
/// Linux ref: `device_unregister` → `device_del` → `kobject_del`
/// (drivers/base/core.c), which removes the class link and the
/// device directory from sysfs.
pub fn class_device_unregister(class: &Arc<Kobject>, name: &str) -> bool {
    let removed_dir = class.remove_child(name);
    let removed_link = class.remove_symlink(name);
    removed_dir || removed_link
}

/// Register a `/sys/dev/char/<major>:<minor>` symlink pointing at the
/// canonical `/sys/class/<class>/<name>` node (and ensure `/sys/dev/block`
/// exists so a udev scandir of it doesn't fail).
///
/// eudev / libudev's `sd_device_new_from_devnum` resolves a device *by
/// devnum* by reading `/sys/dev/char/<maj>:<min>` and `realpath()`-ing it to
/// the class dir; elogind's seat enumeration (`add_match_tag("master-of-seat")`
/// → `sd_device_new_from_device_id("c<maj>:<min>")`) goes through the same
/// path. Without this link the device is invisible to udev-based lookups, so
/// e.g. a DRM card never attaches to a seat and `seat0.CanGraphical` stays
/// false → the compositor's `TakeDevice` finds no GPU.
///
/// Linux ref: `device_add` → `device_create_sys_dev_entry`
/// (drivers/base/core.c) which makes the `/sys/dev/{char,block}/<maj>:<min>`
/// symlinks.
pub fn register_char_dev_link(major: u32, minor: u32, class: &str, name: &str) {
    let root = get_root();
    let dev_dir = get_or_create_child(&root, "dev");
    let dev_char = get_or_create_child(&dev_dir, "char");
    // udev scandir()s both dirs and fails the whole enumerate if either is
    // missing — keep /sys/dev/block present even when no block dev linked yet.
    let _dev_block = get_or_create_child(&dev_dir, "block");
    dev_char.add_symlink(
        format!("{}:{}", major, minor),
        format!("../../class/{}/{}", class, name),
    );
}

/// Like [`register_char_dev_link`] but for block devices
/// (`/sys/dev/block/<major>:<minor>`).
pub fn register_block_dev_link(major: u32, minor: u32, class: &str, name: &str) {
    let root = get_root();
    let dev_dir = get_or_create_child(&root, "dev");
    let _dev_char = get_or_create_child(&dev_dir, "char");
    let dev_block = get_or_create_child(&dev_dir, "block");
    dev_block.add_symlink(
        format!("{}:{}", major, minor),
        format!("../../class/{}/{}", class, name),
    );
}

/// Add a text attribute to a kobject.
/// Linux ref: `sysfs_create_file` → `kernfs_create_file_ns`
///            (fs/sysfs/file.c:413).
///
/// Accepts either a function pointer (`fn() -> String`) or a capturing
/// closure.  Both are kept in shared memory; the callback runs, and is
/// dropped, in the protection domain that publishes it (`published.rs`).
pub fn kobject_add_attr<F>(kobj: &Kobject, name: &'static str, show: F)
where
    F: Fn() -> String + Send + Sync + 'static,
{
    kobject_add_fallible_attr(kobj, name, move || Ok(show()));
}

/// Add a read-only text attribute whose show callback can return a device error.
pub fn kobject_add_fallible_attr<F>(kobj: &Kobject, name: &'static str, show: F)
where
    F: Fn() -> Result<String, FsError> + Send + Sync + 'static,
{
    // The one before is dropped after the lock (as in [`kobject_remove_attr`]).
    let _before = kobj.attrs.lock().insert(name, published::show(show));
}

/// Notify poll/epoll observers of a text attribute after publishing its value.
/// Linux's `kernfs_notify` advances a shared event and wakes the attribute's
/// wait queue; each open consumes that event only when it reads the attribute.
pub fn kobject_notify(kobj: &Kobject, name: &str) {
    let events = kobj.attr_events.lock().get(name).cloned();
    if let Some(events) = events {
        events.generation.fetch_add(1, Ordering::Release);
        events.waiters.notify(crate::POLL_PRI | crate::POLL_ERR);
    }
}

/// Remove a text attribute (and its store, mode and notification state).
/// Linux ref: `sysfs_remove_file` / `sysfs_unmerge_group`.
///
/// When this returns nobody is in its callbacks any more, nor enters them, so
/// what they work on may go. There are two exceptions. A callback that removes
/// its own file is not waited for (Linux needs `sysfs_remove_file_self` for
/// that). And a caller that may not sleep or has a lock, which a callback may
/// want, does not wait at all: what a callback captured then lives until the last
/// run of it is over. The same holds for [`Kobject::remove_child`].
pub fn kobject_remove_attr(kobj: &Kobject, name: &str) {
    // What the callbacks captured is dropped at the end, with no lock held.
    let _show = kobj.attrs.lock().remove(name);
    let _store = kobj.store_attrs.lock().remove(name);
    let _effect = kobj.read_effects.lock().remove(name);
    kobj.modes.lock().remove(name);
    kobj.attr_events.lock().remove(name);
    kobj.drain_file(name);
}

/// Add a binary attribute to a kobject.
/// Linux ref: `sysfs_create_bin_file` (fs/sysfs/bin.c:209).
pub fn kobject_add_bin_attr(kobj: &Kobject, name: &'static str, read: BinAttrRead) {
    // The caller's `Arc` may be its own domain's memory like what it captures.
    let read = published::read(move |offset: usize, buf: &mut [u8]| read(offset, buf));
    let _before = kobj.bin_attrs.lock().insert(name, read);
}

/// [`kobject_add_attr`] for an attribute declared with `mode` rather than
/// the default 0444 — `__ATTR(name, 0400, show, NULL)`, say, which only
/// root may open (the open path checks the mode against the node's root
/// ownership).
pub fn kobject_add_attr_mode<F>(kobj: &Kobject, name: &'static str, mode: u16, show: F)
where
    F: Fn() -> String + Send + Sync + 'static,
{
    kobj.modes.lock().insert(name, mode);
    kobject_add_attr(kobj, name, show);
}

/// An attribute that does something when it is read, like
/// `zram-control/hot_add`: `show` runs once per read from the start of the
/// file, and not for a `stat` or for the read that finds the end of the file
/// (the `seq_file` Linux puts between keeps the text).
pub(crate) fn kobject_add_read_effect_attr<F>(
    kobj: &Kobject,
    name: &'static str,
    mode: u16,
    show: F,
) where
    F: Fn() -> Result<String, FsError> + Send + Sync + 'static,
{
    let _before = kobj.read_effects.lock().insert(name, published::show(show));
    kobject_add_attr_mode(kobj, name, mode, String::new);
}

/// [`kobject_add_bin_attr`] with the `bin_attribute`'s `mode` and `size`,
/// which `stat` reports: `sysfs_create_bin_file` sets the inode's size
/// from `size`, and readers such as dmidecode take the length to read from
/// it. Linux ref: `sysfs_add_bin_file_mode_ns` (fs/sysfs/file.c).
pub fn kobject_add_sized_bin_attr(
    kobj: &Kobject,
    name: &'static str,
    mode: u16,
    size: u64,
    read: BinAttrRead,
) {
    kobj.modes.lock().insert(name, mode);
    kobj.bin_sizes.lock().insert(name, size);
    kobject_add_bin_attr(kobj, name, read);
}

/// A [`BinAttrRead`] over a fixed blob: `offset` past its end reads 0
/// bytes, as `sysfs_kf_bin_read` clamps a read to `size`.
pub fn bin_blob_read(bytes: Vec<u8>) -> BinAttrRead {
    Arc::new(move |offset: usize, buf: &mut [u8]| {
        let Some(rest) = bytes.get(offset..) else {
            return 0;
        };
        let n = rest.len().min(buf.len());
        buf[..n].copy_from_slice(&rest[..n]);
        n
    })
}

/// Add a read-write text attribute (show + store) to a kobject.
///
/// `show` is called on every `read()`.  `store` is called on `write()`
/// and receives the raw user-supplied bytes; returns
/// `Err(FsError::InvalidData)` for malformed input.
///
/// Linux ref: `struct attribute` with both `.show` and `.store`
/// pointers set (`include/linux/sysfs.h:24-26`).  Examples:
/// `cur_state_store` at `drivers/thermal/thermal_sysfs.c:533`,
/// `brightness_store` at `drivers/leds/led-class.c`.
pub fn kobject_add_writable_attr<F, G>(kobj: &Kobject, name: &'static str, show: F, store: G)
where
    F: Fn() -> String + Send + Sync + 'static,
    G: Fn(&[u8]) -> Result<(), crate::FsError> + Send + Sync + 'static,
{
    kobject_add_attr(kobj, name, show);
    let _before = kobj
        .store_attrs
        .lock()
        .insert(name, published::store(store));
}

/// [`kobject_add_writable_attr`] for an attribute that every network namespace has
/// for itself: both functions get the namespace whose sysfs the file is in.
pub(crate) fn kobject_add_net_attr(
    kobj: &Kobject,
    name: &'static str,
    show: NetAttrShow,
    store: NetAttrStore,
) {
    kobject_add_writable_attr(kobj, name, move || show(0), move |data| store(0, data));
    kobj.net_attrs.lock().insert(name, NetAttr { show, store });
}

/// [`kobject_add_writable_attr`] for an attribute whose read can fail:
/// the show callback's error is the read's error, not an empty string.
/// A measured attribute that is also writable must use this: a failed
/// read rendered as `""` would silently report nothing instead of the
/// failure (see `amdgpu_hwmon::publish_writable`).
pub fn kobject_add_fallible_writable_attr<F, G>(
    kobj: &Kobject,
    name: &'static str,
    show: F,
    store: G,
) where
    F: Fn() -> Result<String, FsError> + Send + Sync + 'static,
    G: Fn(&[u8]) -> Result<(), crate::FsError> + Send + Sync + 'static,
{
    kobject_add_fallible_attr(kobj, name, show);
    let _before = kobj
        .store_attrs
        .lock()
        .insert(name, published::store(store));
}

/// Install a writable `uevent` attr on `kobj`: `show()` returns `body`, and
/// `store()` — what `udevadm trigger` / `echo add > uevent` writes — parses
/// the verb and re-broadcasts a netlink uevent for `kobj`.
///
/// In Linux EVERY device kobject's `uevent` attr is writable (`uevent_store`,
/// drivers/base/core.c); a read-only one silently drops `udevadm trigger`, so
/// a freshly started udevd never runs its rules against the device and never
/// writes the `/run/udev/data` entry userspace (libinput, kwin's DRM seat
/// lookup) depends on. The `Weak` ref avoids a closure↔kobject refcount cycle.
pub fn kobject_add_uevent_attr(kobj: &Arc<Kobject>, body: String) {
    kobject_add_live_uevent_attr(kobj, move || body.clone());
}

/// [`kobject_add_uevent_attr`] for a device whose variables change
/// (`uevent_ops->uevent` runs for each event and each read): `body` makes
/// them.
pub fn kobject_add_live_uevent_attr<F>(kobj: &Arc<Kobject>, body: F)
where
    F: Fn() -> String + Send + Sync + 'static,
{
    let weak = Arc::downgrade(kobj);
    kobject_add_writable_attr(kobj, "uevent", body, move |data: &[u8]| {
        if let Some(k) = weak.upgrade() {
            kobject_emit_uevent_from_write(&k, data);
        }
        Ok(())
    });
}

/// Emit a uevent for `kobj` with `action`.
/// Linux ref: `kobject_uevent` (lib/kobject_uevent.c:639).
/// Map the string written to a `uevent` file ("add" / "change" / "remove"
/// / "online" / "offline" …) to a [`UeventAction`]. Unknown verbs fall
/// back to `Change` (matches Linux's `kobject_action_type` leniency for
/// the common trigger verbs). Linux ref: `kobject_synth_uevent`.
pub(crate) fn uevent_action_from_write(data: &[u8]) -> UeventAction {
    let s = core::str::from_utf8(data).unwrap_or("").trim();
    let verb = s.split_whitespace().next().unwrap_or("");
    match verb {
        "add" => UeventAction::Add,
        "remove" => UeventAction::Remove,
        "bind" => UeventAction::Bind,
        "unbind" => UeventAction::Unbind,
        "move" => UeventAction::Move,
        _ => UeventAction::Change,
    }
}

/// Extract the synthetic-event UUID from a `uevent`-attr write, if present.
/// `sd_device_trigger_with_uuid()` writes `"<action> <uuid>"` and the kernel
/// echoes the UUID back as a `SYNTH_UUID=` property on the resulting netlink
/// event; udevd propagates it to the processed event, and a waiter matches its
/// triggered event to that completion. Dropping it makes systemd-logind's seat
/// setup block forever (`"seat0: waiting for N events being processed by
/// udevd"`) — it never marks the DRM card ready, so it never applies the
/// `uaccess` ACL and the session user (the greeter) is denied `/dev/dri/card0`.
/// A bare 8-4-4-4-12 UUID token after the verb is the SYNTH_UUID; `KEY=VALUE`
/// tails are extra env, not a UUID. Linux ref: `kobject_synth_uevent`.
pub(crate) fn uevent_synth_uuid_from_write(data: &[u8]) -> Option<String> {
    let s = core::str::from_utf8(data).ok()?.trim();
    let mut it = s.split_whitespace();
    let _verb = it.next()?;
    let tok = it.next()?;
    let is_uuid = tok.len() == 36
        && tok.as_bytes().iter().enumerate().all(|(i, &b)| match i {
            8 | 13 | 18 | 23 => b == b'-',
            _ => b.is_ascii_hexdigit(),
        });
    is_uuid.then(|| tok.to_string())
}

/// Emit a uevent parsed from a `uevent`-attr write (`udevadm trigger`,
/// `echo change > uevent`, or `sd_device_trigger_with_uuid`), carrying
/// `SYNTH_UUID` when the writer supplied one.
pub(crate) fn kobject_emit_uevent_from_write(kobj: &Kobject, data: &[u8]) {
    kobject_emit_uevent_synth(
        kobj,
        uevent_action_from_write(data),
        uevent_synth_uuid_from_write(data).as_deref(),
    );
}

pub fn kobject_emit_uevent(kobj: &Kobject, action: UeventAction) {
    if matches!(action, UeventAction::Add | UeventAction::Remove) {
        devtmpfs_follows(kobj, action);
    }
    kobject_emit_uevent_synth(kobj, action, None);
}

/// `device_add` calls `devtmpfs_create_node` ahead of the event, and
/// `device_del` calls `devtmpfs_delete_node`. An event that a program asks for
/// makes no node.
fn devtmpfs_follows(kobj: &Kobject, action: UeventAction) {
    if !crate::devfs::follows_devices() {
        return;
    }
    let Some(text) = kobj.attr_show("uevent") else {
        return;
    };
    let value = |key: &str| {
        let mut pairs = text.lines().filter_map(|line| line.split_once('='));
        pairs.find(|(have, _)| *have == key).map(|(_, value)| value)
    };
    let number = |key: &str| value(key).and_then(|value| value.parse::<u32>().ok());
    let (Some(path), Some(major), Some(minor)) =
        (value("DEVNAME"), number("MAJOR"), number("MINOR"))
    else {
        return;
    };
    if action == UeventAction::Remove {
        crate::devfs::node_removed(path);
        return;
    }
    let file_type = match value("DEVTYPE") {
        Some("disk" | "partition") => crate::FileType::Block,
        _ => crate::FileType::Special,
    };
    crate::devfs::node_added(path, file_type, crate::devfs::linux_makedev(major, minor));
}

/// Linux `kobject_uevent_env(kobj, action, envp_ext)`: [`kobject_emit_uevent`]
/// with extra `KEY=VALUE` variables, added before the device's own (as
/// `envp_ext` precedes `uevent_ops->uevent`), e.g. `hwmon_notify_event`'s
/// `NAME=<attribute>` on a KOBJ_CHANGE.
pub fn kobject_emit_uevent_env(kobj: &Kobject, action: UeventAction, env: &[(&str, &str)]) {
    kobject_emit_uevent_extra(kobj, action, None, env);
}

/// Like [`kobject_emit_uevent`] but folds a synthetic-event `SYNTH_UUID` into
/// the broadcast when the triggering write carried one (see
/// [`uevent_synth_uuid_from_write`]).
pub(crate) fn kobject_emit_uevent_synth(
    kobj: &Kobject,
    action: UeventAction,
    synth_uuid: Option<&str>,
) {
    kobject_emit_uevent_extra(kobj, action, synth_uuid, &[]);
}

fn kobject_emit_uevent_extra(
    kobj: &Kobject,
    action: UeventAction,
    synth_uuid: Option<&str>,
    env: &[(&str, &str)],
) {
    // DEVPATH is relative to the sysfs mount: udev/udevd read `/sys$DEVPATH`,
    // so it must NOT carry the `/sys` prefix (else they look up
    // `/sys/sys/...` and the device is never found). `kobj.path()` returns
    // the absolute `/sys/...` path; strip the mount prefix.
    let full = kobj.path();
    let devpath = full.strip_prefix("/sys").unwrap_or(&full).to_string();
    // subsystem = basename of the `subsystem` symlink target if present
    // (matches how udev derives it, and stays correct when a device is
    // rooted under /sys/devices/... rather than directly under its class
    // dir — e.g. evdev nodes at /sys/devices/.../inputN/eventN whose parent
    // kobject is `inputN`, not the `input` class). Falls back to the parent
    // kobject's name, then "kernel". Linux uses the kobject's kset name.
    let subsystem = kobj
        .get_symlink("subsystem")
        .and_then(|t| {
            t.trim_end_matches('/')
                .rsplit('/')
                .next()
                .filter(|s| !s.is_empty())
                .map(|s| s.to_string())
        })
        .or_else(|| kobj.parent.as_ref().map(|p| String::from(p.name.as_str())))
        .unwrap_or_else(|| "kernel".to_string());
    // Make the netlink message self-contained: fold the device's
    // synthesised `uevent` attr (MAJOR=/MINOR=/DEVNAME=/EV=/KEY=/…) into
    // the broadcast as extras, so udevd + the input_id builtin get the
    // full property set without re-reading sysfs. Drop the mandatory trio
    // (we set those from the env) to avoid duplicates.
    let mut extras: alloc::vec::Vec<(String, String)> = env
        .iter()
        .map(|(k, v)| (String::from(*k), String::from(*v)))
        .collect();
    // `zap_modalias_env`: KOBJ_UNBIND carries no MODALIAS.
    let zap = |k: &str| action == UeventAction::Unbind && k == "MODALIAS";
    extras.retain(|(k, _)| !zap(k));
    if let Some(text) = kobj.uevent_text() {
        for line in text.lines() {
            if let Some((k, v)) = line.split_once('=') {
                if !matches!(k, "ACTION" | "DEVPATH" | "SUBSYSTEM" | "SEQNUM") && !zap(k) {
                    extras.push((k.to_string(), v.to_string()));
                }
            }
        }
    }
    // Echo the synthetic-event UUID back so a waiter (systemd-logind) can match
    // its `sd_device_trigger_with_uuid()` to the udev completion event.
    if let Some(uuid) = synth_uuid {
        extras.push((String::from("SYNTH_UUID"), String::from(uuid)));
    }
    crate::uevent::emit_in(kobj.net_ns, action, devpath, subsystem, extras);
}

// ── Coldplug ──────────────────────────────────────────────────────────

/// Walk every kobject under the sysfs root and, for each one that models a
/// *device* (i.e. carries a `uevent` attr — the marker Linux uses to decide a
/// kobject is a real device rather than a plain container dir), broadcast an
/// `add@<devpath>` netlink uevent.
///
/// This is NARF's equivalent of `udevadm trigger --action=add`: udevd + udevadm
/// enumerate `/sys`, then re-trigger every device's `uevent` file so a freshly
/// started udevd (which missed the boot-time ADDs) has devices to process and
/// creates the matching `/dev` nodes. We reuse the exact `kobject_emit_uevent`
/// wire path, so each broadcast carries ACTION=add, DEVPATH, SUBSYSTEM, SEQNUM
/// and — for char/block devices — the MAJOR/MINOR/DEVNAME folded in from the
/// device's `uevent` attr.
///
/// Linux ref: the coldplug loop in `udev_enumerate_scan_devices` +
/// `udev_device_get_is_initialized` writing "add" to each `uevent` file
/// (systemd/src/udev), which the kernel turns into `kobject_uevent(KOBJ_ADD)`
/// (`drivers/base/core.c::uevent_store` → `lib/kobject_uevent.c`).
///
/// Returns the number of ADD uevents emitted.
pub fn coldplug() -> usize {
    let root = get_root();
    let mut count = 0usize;
    coldplug_walk(&root, &mut count);
    count
}

/// Depth-first walk emitting an ADD for every device kobject. A kobject is
/// treated as a device iff it exposes a `uevent` attr (matching Linux's
/// `dev->kobj` having a `uevent` sysfs file only for registered devices).
fn coldplug_walk(kobj: &Arc<Kobject>, count: &mut usize) {
    if kobj.has_attr("uevent") {
        // No device is new, so devtmpfs gets no node.
        kobject_emit_uevent_synth(kobj, UeventAction::Add, None);
        *count += 1;
    }
    // Snapshot children so the emit above (and the recursion below) never runs
    // while holding this node's children lock.
    let children = narf_lib::sync::tcb_vec_snapshot_pre_reserved(&kobj.children);
    for child in &children {
        coldplug_walk(child, count);
    }
}

// ── Internal helpers ──────────────────────────────────────────────────

/// Return `parent`'s child named `name`, creating an empty container
/// kobject if it doesn't exist yet. Exposed so out-of-crate bridges can
/// build shared paths like `/sys/devices/platform/...` idempotently.
pub fn get_or_create_child(parent: &Arc<Kobject>, name: &str) -> Arc<Kobject> {
    if let Some(c) = parent.get_child(name) {
        return c;
    }
    Kobject::new_child(parent.clone(), name)
}

// ── Auto-population ───────────────────────────────────────────────────

/// Register `/sys/class/tty/tty0/active` — the attribute systemd-logind reads to
/// learn the active VT on seat0.
///
/// logind's `sd-device` `seat_read_active_vt()` opens
/// `/sys/class/tty/tty0/active` and parses `ttyN`; the session whose `VTNr`
/// equals N is the seat's active session, and only the active session is handed
/// DRM device fds via `TakeDevice`. Without this attribute logind logs "System
/// has /dev/tty0 but not /sys/class/tty/tty0/active which is broken, ignoring"
/// and can never determine the active graphical session — so it refuses
/// TakeDevice, the compositor's fallback direct-open of `/dev/dri/card0` is
/// denied, and the screen stays black.
///
/// The value tracks [`crate::vt::active_vt`] so it agrees with the
/// `VT_GETSTATE` ioctl. Linux ref: `drivers/tty/vt/vt.c` — the `active` sysfs
/// attribute of the `tty0` console device.
pub fn populate_tty_class() {
    let class_tty = class_register("tty");
    let tty0 = class_device_register(class_tty.clone(), "tty0");
    kobject_add_attr(&tty0, "active", crate::vt::active_sysfs);
    // `/sys/class/tty/console/active`: the registered consoles, the one
    // `/dev/console` opens last (`show_cons_active`). systemd's getty
    // generator starts a serial getty for every serial name listed, and
    // plymouth takes its console from the last. See `console_tty::active_sysfs`.
    let console = class_device_register(class_tty.clone(), "console");
    kobject_add_attr(&console, "active", console_active_sysfs);

    // `ttyS0`, the 8250 UART's own tty (char 4:64). Its device carries a
    // writable `uevent` so `udevadm trigger` coldplugs it: udev tags it for
    // systemd (`99-systemd.rules`, SUBSYSTEM=="tty"), which then has the
    // `dev-ttyS0.device` that `serial-getty@ttyS0.service` binds to. Linux
    // parents it under the UART's platform/pnp device; a virtual parent
    // gives udev the same SUBSYSTEM, KERNEL and DEVNAME.
    let root = get_root();
    let devices = get_or_create_child(&root, "devices");
    let virtual_devices = get_or_create_child(&devices, "virtual");
    let virtual_tty = get_or_create_child(&virtual_devices, "tty");
    let ttys0 = get_or_create_child(&virtual_tty, "ttyS0");
    kobject_add_attr(&ttys0, "dev", || String::from("4:64\n"));
    add_writable_uevent(&ttys0, String::from("MAJOR=4\nMINOR=64\nDEVNAME=ttyS0\n"));
    ttys0.add_symlink("subsystem", "../../../../class/tty");
    class_tty.add_symlink("ttyS0", "../../devices/virtual/tty/ttyS0");
    let dev_dir = get_or_create_child(&root, "dev");
    let dev_char = get_or_create_child(&dev_dir, "char");
    let _dev_block = get_or_create_child(&dev_dir, "block");
    dev_char.add_symlink("4:64", "../../devices/virtual/tty/ttyS0");
}

/// `/sys/class/graphics/fbcon`, the text console on the framebuffer (`fbcon_init_device`).
/// The console does not turn its text, so `rotate` is 0 and takes nothing, as in a Linux
/// without `CONFIG_FRAMEBUFFER_CONSOLE_ROTATION`.
pub fn populate_fbcon() {
    let fbcon = class_device_register(class_register("graphics"), "fbcon");
    let blink = || alloc::format!("{}\n", narf_console::vt::cursor_blink());
    kobject_add_writable_attr(&fbcon, "cursor_blink", blink, |text| {
        narf_console::vt::set_cursor_blink(leading_number(text) != 0);
        Ok(())
    });
    kobject_add_writable_attr(&fbcon, "rotate", || String::from("0\n"), |_| Ok(()));
    kobject_add_writable_attr(&fbcon, "rotate_all", String::new, |_| Ok(()));
    fbcon.modes.lock().insert("rotate_all", 0o200);
}

/// `simple_strtoul(text, NULL, 0)`: the number at the start, 0 if there is none.
fn leading_number(text: &[u8]) -> u64 {
    let text = core::str::from_utf8(text).unwrap_or_default();
    let (digits, radix) = match text.strip_prefix("0x").or(text.strip_prefix("0X")) {
        Some(digits) => (digits, 16),
        None if text.starts_with('0') => (text, 8),
        None => (text, 10),
    };
    let digits = digits.chars().map_while(|c| c.to_digit(radix));
    digits.fold(0u64, |n, digit| {
        n.wrapping_mul(u64::from(radix))
            .wrapping_add(u64::from(digit))
    })
}

/// Called after a logical VT switch, with the VT state lock released. logind
/// watches this attribute with an empty epoll interest mask: POLL_ERR must
/// still wake it so it can refresh the active session and device ACLs.
pub(crate) fn notify_tty_active() {
    let tty0 = get_root()
        .get_child("class")
        .and_then(|class| class.get_child("tty"))
        .and_then(|tty| tty.get_child("tty0"));
    if let Some(tty0) = tty0 {
        kobject_notify(&tty0, "active");
    }
}

/// Contents of `/sys/class/tty/console/active`.
pub fn console_active_sysfs() -> String {
    crate::console_tty::active_sysfs()
}

#[derive(Clone)]
struct BlockProjection {
    id: narf_block::disk_policy::DevId,
    parent: Option<&'static str>,
    /// The directory below `/sys/devices` holding the whole disk
    /// (`block_host::Placement::dir`).
    dir: ArenaString,
    number: (u32, u32),
    /// What a device-mapper mapping is stacked on: names and registrations.
    backings: TcbVec<(&'static str, narf_block::disk_policy::DevId)>,
}

// Serializes graph refreshes, never held by the block or device-mapper registries.
static BLOCK_PUBLICATION: IrqSafeSpinLock<TcbMap<&'static str, BlockProjection>> =
    IrqSafeSpinLock::new(TcbMap::new());

fn block_node(
    devices: &Arc<Kobject>,
    dir: &str,
    name: &str,
    parent: Option<&str>,
) -> Option<Arc<Kobject>> {
    let container = block_host::lookup(devices, dir)?;
    match parent {
        Some(parent) => container.get_child(parent)?.get_child(name),
        None => container.get_child(name),
    }
}

/// Publish canonical disk and partition kobjects and their Linux discovery links.
pub fn populate_block_class() {
    zram::populate_control_class();
    refresh_block_devices();
}

/// Adds the attributes that a driver's disks have in `/sys/block/<disk>/`. It
/// is asked about every disk, as often as the tree is refreshed.
pub type DiskAttrs = fn(name: &'static str, disk: &Kobject);
static DISK_ATTRS: IrqSafeSpinLock<TcbVec<DiskAttrs>> = IrqSafeSpinLock::new(TcbVec::new());

/// The disks of a driver of another crate have attributes of their own.
pub fn register_disk_attrs(add: DiskAttrs) {
    let mut all = DISK_ATTRS.lock();
    if !all.iter().any(|&a| core::ptr::fn_addr_eq(a, add)) {
        all.push(add);
    }
}

/// Refresh block discovery after a registration, table change, rename or removal.
/// Callers release device-mapper and block-registry locks before entering here.
/// This updates the graph only; the caller owns its operation's uevent/cookie.
pub fn refresh_block_devices() {
    // A disk gets its scheduler with its limits, for which the driver is
    // asked outside the lock.
    let mut disks = narf_block::block_devices();
    disks.retain(|disk| disk.partno.is_none());
    for disk in disks {
        if disk.dev.queue().is_some() {
            disk.knobs.ensure(&*disk.dev);
        }
    }
    let _settle = SettleRemovals::after_unlock();
    let mut published = BLOCK_PUBLICATION.lock();
    let registered = narf_block::block_devices_in_pieces();
    // A partition lives in its disk's directory.
    let placements: TcbMap<_, _> = registered
        .iter()
        .filter(|dev| partition_parent(dev).is_none())
        .map(|dev| (dev.name, block_host::placement(dev)))
        .collect();
    let current: TcbMap<_, _> = registered
        .iter()
        .map(|dev| {
            let mapping = crate::device_mapper::mapping_info(dev.name);
            let disk = partition_parent(dev).unwrap_or(dev.name);
            (
                dev.name,
                BlockProjection {
                    id: dev.dev_id,
                    parent: partition_parent(dev),
                    dir: placements.get(disk).map_or_else(
                        || ArenaString::copy_from_str(block_host::VIRTUAL_BLOCK),
                        |p| ArenaString::copy_from_str(&p.dir),
                    ),
                    number: crate::devfs_block::device_number(dev.name, dev.minor),
                    backings: mapping
                        .map_or_else(TcbVec::new, |info| info.backings.into_iter().collect()),
                },
            )
        })
        .collect();
    let root = get_root();
    let class_block = {
        let class_dir = get_or_create_child(&root, "class");
        get_or_create_child(&class_dir, "block")
    };
    let sys_block = get_or_create_child(&root, "block");
    let devices = get_or_create_child(&root, "devices");
    let _virtual_block = block_host::ensure(&devices, block_host::VIRTUAL_BLOCK);
    let dev_dir = get_or_create_child(&root, "dev");
    let dev_block = get_or_create_child(&dev_dir, "block");
    let _dev_char = get_or_create_child(&dev_dir, "char");

    // Registration IDs distinguish replacement from refresh: an open sysfs
    // inode for a removed mapping must not become the replacement's inode.
    for (&name, previous) in published.iter() {
        let replacement = current.get(name);
        let same = replacement.is_some_and(|next| {
            next.id == previous.id && next.parent == previous.parent && next.dir == previous.dir
        });
        // Drop the links to every backing this device no longer has, or
        // whose registration was replaced.
        for &(backing, id) in &previous.backings {
            let kept = same
                && replacement.is_some_and(|next| next.backings.contains(&(backing, id)))
                && current.get(backing).is_some_and(|info| info.id == id);
            if kept {
                continue;
            }
            if let Some(holders) = published
                .get(backing)
                .and_then(|info| block_node(&devices, info.dir.as_str(), backing, info.parent))
                .and_then(|node| node.get_child("holders"))
            {
                holders.remove_symlink(name);
            }
            if let Some(slaves) = block_node(&devices, previous.dir.as_str(), name, previous.parent)
                .and_then(|node| node.get_child("slaves"))
            {
                slaves.remove_symlink(backing);
            }
        }
        if !same {
            let container = block_host::lookup(&devices, previous.dir.as_str());
            let parent = match previous.parent {
                Some(disk) => container.and_then(|c| c.get_child(disk)),
                None => container,
            };
            if let Some(parent) = parent {
                parent.remove_child(name);
            }
            class_block.remove_symlink(name);
            sys_block.remove_symlink(name);
        }
        if !same || replacement.is_some_and(|next| next.number != previous.number) {
            dev_block.remove_symlink(&format!("{}:{}", previous.number.0, previous.number.1));
        }
    }

    block_host::materialize_controllers();
    // Device-mapper owns major 253 and its allocated minor; loop and zram
    // devices have a major of their own. Other block devices use major 259
    // and their registry minor, matching devfs.
    for dev in registered {
        let name: &'static str = dev.name;
        let (major, minor) = current[&name].number;
        // A partition carries GPT/MBR metadata; its uevent must say
        // DEVTYPE=partition so udev applies blkid and by-uuid rules instead
        // of treating it as a whole disk. This distinction is what turns an
        // fstab UUID into a satisfied systemd .device unit.
        let is_partition = dev.partno.is_some() || dev.partition.is_some();
        let devtype = if is_partition { "partition" } else { "disk" };
        // A filesystem UUID is already discovered while registering a
        // partition. Carry it through the ADD event so udev can associate the
        // existing `/dev/disk/by-uuid/<uuid>` devfs alias with this device.
        // SYSTEMD_ALIAS is required as well: device units are synthesized
        // from the udev database, not by stat'ing an already-resolvable devfs
        // symlink, so DEVLINKS alone does not satisfy fstab's UUID job.
        let fs_identity = dev
            .partition
            .as_ref()
            .filter(|partition| !partition.fs_uuid.is_empty())
            .map(|partition| {
                format!(
                    "ID_FS_UUID={}\nID_FS_UUID_ENC={}\nID_FS_USAGE=filesystem\nDEVLINKS=/dev/disk/by-uuid/{}\nSYSTEMD_ALIAS=/dev/disk/by-uuid/{}\n",
                    partition.fs_uuid,
                    partition.fs_uuid,
                    partition.fs_uuid,
                    partition.fs_uuid
                )
            })
            .unwrap_or_default();

        let disk = partition_parent(&dev);
        if disk.is_none() {
            block_host::materialize(&dev);
        }
        let container = block_host::ensure(&devices, current[&name].dir.as_str());
        let parent = match disk {
            Some(disk) => get_or_create_child(&container, disk),
            None => container,
        };
        let kobj = get_or_create_child(&parent, name);
        let path = kobj.path();
        if disk.is_none() {
            sys_block.add_symlink(name, block_host::rel_link(&sys_block.path(), &path));
        }
        class_block.add_symlink(name, block_host::rel_link(&class_block.path(), &path));
        dev_block.add_symlink(
            format!("{major}:{minor}"),
            block_host::rel_link(&dev_block.path(), &path),
        );
        // A whole disk names the device it hangs off (`device_add` →
        // `device_add_class_symlinks`); a virtual disk has none.
        let host_device = disk
            .is_none()
            .then(|| placements.get(name).and_then(|p| p.device.clone()))
            .flatten();
        match &host_device {
            Some(device) => kobj.add_symlink(
                "device",
                block_host::rel_link(&path, &format!("/sys/devices/{device}")),
            ),
            None => {
                kobj.remove_symlink("device");
            }
        }

        // Linux reports size in 512-byte sectors for every logical block size.
        // Sysfs must not retain an open block handle: device-mapper counts
        // guarded handles when deciding whether DM_DEV_REMOVE is busy.
        let volume = Arc::downgrade(&dev.dev);
        let stats = dev.stats.clone();
        kobject_add_attr(&kobj, "stat", move || {
            crate::procfs::aggregate::disk_stat_line(&stats, is_partition)
        });
        if let Some(partno) = dev.partno {
            kobject_add_attr(&kobj, "partition", move || format!("{partno}\n"));
        }
        kobject_add_attr(&kobj, "size", move || {
            let sectors = volume.upgrade().map_or(0, |volume| {
                volume
                    .capacity()
                    .saturating_mul(u64::from(volume.lba_size()))
                    / 512
            });
            format!("{sectors}\n")
        });
        let volume = Arc::downgrade(&dev.dev);
        kobject_add_attr(&kobj, "ro", move || {
            format!(
                "{}\n",
                u8::from(volume.upgrade().is_none_or(|volume| volume.is_read_only()))
            )
        });
        add_block_stacking_dirs(&kobj, is_partition);
        // `removable` and `queue/` belong to the gendisk (`disk_attrs`,
        // `blk_register_queue`); a partition has `part_attrs` only.
        if is_partition {
            block_queue::add_partition_attrs(&kobj, &dev);
        } else {
            // `GENHD_FL_NO_PART`.
            let is_zram = crate::devfs_zram::device_number(name).is_some();
            let no_part = is_zram || crate::device_mapper::mapping_info(name).is_some();
            block_queue::add_disk_attrs(&kobj, &dev, no_part);
        }
        kobject_add_attr(&kobj, "dev", move || format!("{major}:{minor}\n"));
        // A mapping's identity is its `dm/` directory, which `10-dm.rules`
        // reads (`TEST=="dm"`, `$attr{dm/name}`). Linux `dm-<minor>` uevents
        // carry only the generic block variables: `/dev/mapper/<name>` is
        // udev's to create, on the resume CHANGE (see `dm_activated`).
        if crate::device_mapper::mapping_info(name).is_some() {
            add_dm_attrs(&kobj, name, dev.dev_id);
        }
        if let Some(device) = crate::devfs_zram::by_name(name) {
            zram::add_disk_attrs(&kobj, &device);
        }
        if !is_partition {
            let drivers = DISK_ATTRS.lock().clone();
            drivers.iter().for_each(|add| add(name, &kobj));
        }
        // `dev` (<major>:<minor>) + writable `uevent` (MAJOR/MINOR/DEVNAME)
        // are what `udevadm info` and the coldplug walker read to synthesise
        // an ADD carrying the block dev_t; without them udev can't create
        // /dev/<name>. Linux ref: `block/genhd.c` (disk_add) exposes the same
        // `dev` + `uevent` attrs. `subsystem` → /sys/class/block so the
        // coldplug walker derives SUBSYSTEM=block.
        add_writable_uevent(
            &kobj,
            format!(
                "MAJOR={major}\nMINOR={minor}\nDEVNAME={name}\nDEVTYPE={devtype}\n{fs_identity}",
            ),
        );
        kobj.add_symlink("subsystem", block_host::rel_link(&path, "/sys/class/block"));
        // Hardware identity of a whole disk (NVMe namespace): the
        // attributes Linux `nvme_ns_id_attrs` exposes on the gendisk
        // (`wwid`, `nsid`, `eui`, `nguid`, `uuid`) and the controller's
        // `model` / `serial` / `firmware_rev` under `device/`. These — not
        // the enumeration-order name — identify the disk.
        if let (None, Some(id)) = (dev.parent, dev.identity.as_ref()) {
            add_identity_attrs(&kobj, id, host_device.is_none());
        }
    }
    for (&name, projection) in &current {
        if projection.backings.is_empty() {
            continue;
        }
        let Some(mapped) = block_node(&devices, &projection.dir, name, projection.parent) else {
            continue;
        };
        let slaves = get_or_create_child(&mapped, "slaves");
        for &(backing, id) in &projection.backings {
            let Some(backing_node) = current
                .get(backing)
                .filter(|info| info.id == id)
                .and_then(|info| block_node(&devices, info.dir.as_str(), backing, info.parent))
            else {
                continue;
            };
            slaves.add_symlink(
                backing,
                block_host::rel_link(&slaves.path(), &backing_node.path()),
            );
            let holders = get_or_create_child(&backing_node, "holders");
            holders.add_symlink(name, block_host::rel_link(&holders.path(), &mapped.path()));
        }
    }
    *published = current;
    populate_device_mapper_control(&root);
}

fn add_dm_attrs(node: &Arc<Kobject>, name: &'static str, id: narf_block::disk_policy::DevId) {
    let dm = get_or_create_child(node, "dm");
    for attr in ["name", "uuid", "suspended"] {
        kobject_add_attr(&dm, attr, move || {
            // An old open inode must not resolve a newly registered mapping
            // with the same dm-N name after removal.
            if !narf_block::block_devices()
                .iter()
                .any(|dev| dev.name == name && dev.dev_id == id)
            {
                return String::new();
            }
            let Some(info) = crate::device_mapper::mapping_info(name) else {
                return String::new();
            };
            match attr {
                "name" => format!("{}\n", info.name),
                "uuid" => format!("{}\n", info.uuid),
                _ => format!("{}\n", u8::from(info.suspended)),
            }
        });
    }
}

fn populate_device_mapper_control(root: &Arc<Kobject>) {
    let devices = get_or_create_child(root, "devices");
    let virtual_devices = get_or_create_child(&devices, "virtual");
    let misc = get_or_create_child(&virtual_devices, "misc");
    let control = get_or_create_child(&misc, "device-mapper");
    kobject_add_attr(&control, "dev", || "10:236\n".to_string());
    add_writable_uevent(
        &control,
        "MAJOR=10\nMINOR=236\nDEVNAME=mapper/control\n".to_string(),
    );
    control.add_symlink("subsystem", "../../../../class/misc");
    let class = get_or_create_child(root, "class");
    get_or_create_child(&class, "misc")
        .add_symlink("device-mapper", "../../devices/virtual/misc/device-mapper");
    let dev = get_or_create_child(root, "dev");
    get_or_create_child(&dev, "char")
        .add_symlink("10:236", "../../devices/virtual/misc/device-mapper");
}

/// Only numbered partitions share their parent's gendisk directory. Stacked
/// devices can also carry a registry parent while owning a separate gendisk.
fn partition_parent(dev: &narf_block::registry::RegisteredBlockDevice) -> Option<&'static str> {
    dev.partno.and(dev.parent)
}

/// The stacking directories of a block device. `holders/` lists the devices
/// stacked on top of this one (device-mapper, md, bcache) and exists on
/// every disk and partition (`bd_holder_dir`, created in `add_disk` /
/// `add_partition`); `slaves/` lists what a disk is itself stacked on and
/// exists on whole disks only (`disk->slave_dir`). Device-mapper populates
/// the reciprocal links after all canonical nodes exist. Both must exist:
/// multipath's `sysfs_is_multipathed` and lsblk scan `holders/` on every
/// device and report an error when the directory cannot be opened.
fn add_block_stacking_dirs(node: &Arc<Kobject>, is_partition: bool) {
    let _ = get_or_create_child(node, "holders");
    if !is_partition {
        let _ = get_or_create_child(node, "slaves");
    }
}

/// `device_dir`: no physical parent carries the controller strings, so
/// they go in a `device/` directory of the disk itself.
fn add_identity_attrs(node: &Arc<Kobject>, id: &Arc<narf_block::DiskIdentity>, device_dir: bool) {
    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }
    let wwid = format!("{}\n", id.wwid());
    kobject_add_attr(node, "wwid", move || wwid.clone());
    if id.nsid != 0 {
        let nsid = format!("{}\n", id.nsid);
        kobject_add_attr(node, "nsid", move || nsid.clone());
    }
    if let Some(e) = id.eui64 {
        let v = format!("{}\n", hex(&e));
        kobject_add_attr(node, "eui", move || v.clone());
    }
    if let Some(g) = id.nguid {
        let v = format!("{}\n", hex(&g));
        kobject_add_attr(node, "nguid", move || v.clone());
    }
    if let Some(u) = id.uuid {
        let v = format!("{}\n", narf_block::registry::format_uuid_bytes(&u));
        kobject_add_attr(node, "uuid", move || v.clone());
    }
    for (attr, value) in [
        ("model", &id.model),
        ("serial", &id.serial),
        ("firmware_rev", &id.firmware),
    ] {
        if device_dir && !value.is_empty() {
            let v = format!("{value}\n");
            let device = get_or_create_child(node, "device");
            kobject_add_attr(&device, attr, move || v.clone());
        }
    }
}

/// Size of one PCIe function's config-space file.
///
/// PCIe defines a 4 KiB extended configuration space per function. Unlike the
/// old DRM-only projection, this reader accesses the function's ECAM window on
/// every read, just like Linux's `pci_read_config_*()` path behind
/// `/sys/bus/pci/devices/*/config`.
const PCI_CONFIG_SPACE_BYTES: usize = narf_bus::pci::CFG_WINDOW_BYTES as usize;

fn pci_slot_name(addr: narf_bus::PcieAddr) -> String {
    format!(
        "{:04x}:{:02x}:{:02x}.{}",
        addr.segment, addr.bus, addr.device, addr.function
    )
}

fn pci_host_name(addr: narf_bus::PcieAddr) -> String {
    format!("pci{:04x}:{:02x}", addr.segment, addr.bus)
}

/// Render Linux's PCI modalias from the discovery-time authoritative device
/// identity. The bus registry reads these fields from the real type-0 header
/// during ECAM enumeration; this function does not assign compatibility IDs.
/// The same string is the `modalias` file's content and the `MODALIAS=`
/// uevent key (`pciutils` resolves it to "Kernel modules", `lspci -k`).
fn pci_modalias(device: &narf_bus::BusDevice) -> String {
    let class = device.id.class;
    format!(
        "pci:v{:08X}d{:08X}sv{:08X}sd{:08X}bc{:02X}sc{:02X}i{:02X}",
        device.id.vendor as u32,
        device.id.device as u32,
        device.id.subsystem_vendor as u32,
        device.id.subsystem_id as u32,
        (class >> 16) & 0xff,
        (class >> 8) & 0xff,
        class & 0xff,
    )
}

fn pci_uevent_body(device: &narf_bus::BusDevice, slot_name: &str) -> String {
    format!(
        "PCI_CLASS={:06X}\nPCI_ID={:04X}:{:04X}\nPCI_SUBSYS_ID={:04X}:{:04X}\nPCI_SLOT_NAME={slot_name}\nMODALIAS={}\n",
        device.id.class,
        device.id.vendor,
        device.id.device,
        device.id.subsystem_vendor,
        device.id.subsystem_id,
        pci_modalias(device),
    )
}

/// Read an actual PCIe ECAM config window through the mapping owned by
/// `narf_bus`. A missing mapping is an I/O absence, not a source of invented
/// zero bytes: returning EOF leaves the binary attr present while preventing a
/// stale physical-address dereference after removal.
fn pci_config_read(cfg_phys: narf_memory::PhysAddr, offset: usize, buf: &mut [u8]) -> usize {
    if offset >= PCI_CONFIG_SPACE_BYTES || buf.is_empty() {
        return 0;
    }
    let count = (PCI_CONFIG_SPACE_BYTES - offset).min(buf.len());
    let Some(base) = narf_bus::ecam::ptr_for(cfg_phys, offset as u64) else {
        return 0;
    };

    // ECAM is device memory. Keep all volatile loads bracketed exactly as the
    // bus config accessors do, so the compiler cannot fold or reorder a
    // userspace config read around another MMIO operation.
    core::sync::atomic::compiler_fence(Ordering::SeqCst);
    for (index, byte) in buf[..count].iter_mut().enumerate() {
        // SAFETY: `offset + count <= 4096`, `base` is the mapped ECAM pointer
        // at `offset`, and each byte remains within this function's window.
        *byte = unsafe { core::ptr::read_volatile(base.add(index)) };
    }
    core::sync::atomic::compiler_fence(Ordering::SeqCst);
    count
}

/// Read one config-space dword through the sysfs config path. `None`
/// when the window is unmapped — unlike a raw ECAM read, which yields
/// all-ones for an unmapped window, this never fabricates a value.
fn pci_config_dword(cfg_phys: narf_memory::PhysAddr, offset: usize) -> Option<u32> {
    let mut buf = [0u8; 4];
    if pci_config_read(cfg_phys, offset, &mut buf) != 4 {
        return None;
    }
    Some(u32::from_le_bytes(buf))
}

/// Linux `resource` flag bits (`include/linux/ioport.h`).
const PCI_RESOURCE_IO: u64 = 0x100; // IORESOURCE_IO
const PCI_RESOURCE_MEM: u64 = 0x200; // IORESOURCE_MEM
const PCI_RESOURCE_PREFETCH: u64 = 0x2000; // IORESOURCE_PREFETCH
const PCI_RESOURCE_READONLY: u64 = 0x4000; // IORESOURCE_READONLY
const PCI_RESOURCE_SIZEALIGN: u64 = 0x40000; // IORESOURCE_SIZEALIGN
const PCI_RESOURCE_MEM_64: u64 = 0x100000; // IORESOURCE_MEM_64
/// `IORESOURCE_ROM_ENABLE`: the ROM decoder was on at enumeration.
const PCI_RESOURCE_ROM_ENABLE: u64 = 0x1;

/// `decode_bar` (`drivers/pci/probe.c`) plus the `IORESOURCE_SIZEALIGN`
/// `__pci_read_base` adds: the BAR's low type bits, the resource type,
/// and prefetch / 64-bit for a memory BAR. `pciutils` takes the BAR type
/// (I/O, 32- / 64-bit, prefetchable) from the low four bits.
fn pci_bar_flags(raw: u32) -> u64 {
    if raw & 1 != 0 {
        return u64::from(raw & 0x3) | PCI_RESOURCE_IO | PCI_RESOURCE_SIZEALIGN;
    }
    let mut flags = u64::from(raw & 0xf) | PCI_RESOURCE_MEM | PCI_RESOURCE_SIZEALIGN;
    if raw & 0x8 != 0 {
        flags |= PCI_RESOURCE_PREFETCH;
    }
    if raw & 0x6 == 0x4 {
        flags |= PCI_RESOURCE_MEM_64;
    }
    flags
}

/// The standard BARs and the ROM BAR register a header type has
/// (`pci_setup_device`): six and 0x30 for a type-0 header, two and 0x38
/// (`PCI_ROM_ADDRESS1`) for a type-1 bridge, one and no ROM for CardBus.
/// Registers past those BARs are bus numbers and bridge windows, never
/// BARs, so nothing may size them.
fn pci_header_bars(cfg_phys: narf_memory::PhysAddr) -> Option<(u8, Option<usize>)> {
    let mut header = [0u8; 1];
    if pci_config_read(cfg_phys, 0x0E, &mut header) != 1 {
        return None;
    }
    match header[0] & 0x7f {
        0 => Some((6, Some(0x30))),
        1 => Some((2, Some(0x38))),
        2 => Some((1, None)),
        _ => None,
    }
}

/// Linux `resource` file (`drivers/pci/pci-sysfs.c: resource_show`):
/// `0x%016llx 0x%016llx 0x%016llx` lines (start, end, flags) — the seven
/// below, then the VF BAR and bridge window lines of
/// [`pci_resource_lines::after_rom`].
fn pci_resource_body(device: &narf_bus::BusDevice) -> String {
    let mut out = pci_std_resource_body(device);
    out.push_str(&pci_resource_lines::after_rom(device));
    out
}

/// The six standard BAR slots plus the expansion ROM.
///
/// BARs are sized once, at first populate, with the in-tree sizing ritual
/// (`narf_bus::read_bar`: decode disable, mask probe, restore, verify),
/// and only the BARs the header type has: a bridge has two, CardBus one.
/// A function a driver already owns at its first populate (a VMD child,
/// appended and bound inside the VMD probe) is never sized here: its
/// lines come from the sizing its driver's probe did
/// (`narf_bus::pci_resources::sized_bar`). The ROM line is the
/// enumeration-time record (`narf_bus::pci_rom::rom_resource`).
/// A slot whose BAR is unimplemented, unprogrammed, or unsizable prints
/// as all zeros, exactly as Linux prints an unassigned BAR. A 64-bit
/// BAR's high half is not a separate resource: `read_bar` reports it
/// `OutOfRange`, so its line is zeros. Flags are Linux's resource flags
/// ([`pci_bar_flags`]).
///
/// Sizing runs only when at least one BAR or ROM dword is nonzero: an
/// unmapped config window (the kernel-test fixture's `cfg_phys = 0`)
/// reads back all-ones through `read_bar`'s raw ECAM accessors, which
/// would fabricate a bogus I/O BAR. The all-zero fast path keeps that
/// window out of the sizing ritual entirely. On real hardware a device
/// whose BARs firmware left at zero is genuinely unprogrammed, so zeros
/// are the honest answer there too.
fn pci_std_resource_body(device: &narf_bus::BusDevice) -> String {
    const ZERO_LINE: &str = "0x0000000000000000 0x0000000000000000 0x0000000000000000\n";
    let narf_bus::BusKind::Pcie { cfg_phys, .. } = device.kind else {
        return ZERO_LINE.repeat(7);
    };
    let Some((nbars, rom_reg)) = pci_header_bars(cfg_phys) else {
        return ZERO_LINE.repeat(7);
    };
    // Raw BAR dwords + ROM BAR through the safe config path.
    let mut raw = [0u32; 6];
    for (i, slot) in raw.iter_mut().enumerate().take(usize::from(nbars)) {
        *slot = pci_config_dword(cfg_phys, 0x10 + 4 * i).unwrap_or(0);
    }
    let rom_raw = rom_reg.map_or(0, |reg| pci_config_dword(cfg_phys, reg).unwrap_or(0));
    if raw.iter().all(|&v| v == 0) && rom_raw == 0 {
        return ZERO_LINE.repeat(7);
    }
    let bound = narf_bus::pci_driver_core::bound_driver(device.addr).is_some();
    let mut out = String::new();
    for idx in 0..narf_bus::NUM_BARS {
        if idx >= nbars {
            out.push_str(ZERO_LINE);
            continue;
        }
        let sized = if bound {
            // LINUX-GAP: a BAR the bound driver never sized prints as
            // unassigned; sizing it now would disturb live decoding.
            narf_bus::pci_resources::sized_bar(device.addr, idx)
        } else {
            // SAFETY: `read_bar` requires exclusive ownership of the
            // device's config window with all BAR users quiesced. This
            // runs only at first populate (guarded by
            // `has_attr("resource")` in `populate_pci_devices`) of a
            // function no driver owns: boot populates every function
            // before `Stage::Device` probing, and a function a rescan adds
            // is populated before `device_attach` (`pci_remove`). A sizing
            // failure leaves the slot as zeros, never a guess.
            // `idx < nbars` keeps the probe on BAR registers only.
            unsafe { narf_bus::read_bar(device, idx) }
                .ok()
                .map(|bar| (bar.phys.raw(), bar.size))
        };
        // Unimplemented / out-of-range (64-bit high half) / unsizable /
        // unprogrammed: Linux prints an unassigned BAR.
        let (start, end, flags) = match sized {
            Some((phys, size)) if size != 0 && phys != 0 => (
                phys,
                phys.wrapping_add(size.wrapping_sub(1)),
                pci_bar_flags(raw[usize::from(idx)]),
            ),
            _ => (0, 0, 0),
        };
        out.push_str(&format!("0x{start:016x} 0x{end:016x} 0x{flags:016x}\n"));
    }
    // Expansion ROM (line 7): `pci_read_bases` sets MEM | PREFETCH |
    // READONLY | SIZEALIGN, plus ROM_ENABLE for a decoder left on.
    match narf_bus::pci_rom::rom_resource(device) {
        Some((start, size, enabled)) if start != 0 => {
            let enable = if enabled { PCI_RESOURCE_ROM_ENABLE } else { 0 };
            out.push_str(&format!(
                "0x{start:016x} 0x{:016x} 0x{:016x}\n",
                start.wrapping_add(size - 1),
                PCI_RESOURCE_MEM
                    | PCI_RESOURCE_PREFETCH
                    | PCI_RESOURCE_READONLY
                    | PCI_RESOURCE_SIZEALIGN
                    | enable,
            ));
        }
        _ => out.push_str(ZERO_LINE),
    }
    out
}

/// Linux `irq` file: the interrupt line byte (config offset 0x3C) as a
/// decimal number. This is the INTx value firmware assigned; MSI/MSI-X
/// first vectors live in per-driver state with no central record, so a
/// device whose driver enabled MSI still reports its line byte here.
/// A central MSI-vector record is the follow-up; guessing a vector is
/// not an option.
fn pci_irq_line(device: &narf_bus::BusDevice) -> u8 {
    let narf_bus::BusKind::Pcie { cfg_phys, .. } = device.kind else {
        return 0;
    };
    let mut byte = [0u8; 1];
    if pci_config_read(cfg_phys, 0x3C, &mut byte) != 1 {
        return 0;
    }
    byte[0]
}

/// Publish the generic driver-bind projection for every device the
/// match-table dispatcher bound: `/sys/bus/pci/drivers/<driver>/` with
/// one symlink per bound device, plus the device's `driver` symlink.
/// This is the Linux driver-core shape (`pciutils` reads the device
/// link for "Kernel driver in use", `lspci -k`); the link targets
/// mirror the net bridge's (`publish_net_iface_entry`) exactly.
///
/// Idempotent (`add_symlink` replaces): safe to call at the end of
/// every [`populate_pci_devices`] run and again from the Late initcall
/// in `frame`, which is the boot path that actually publishes bindings —
/// early sysfs population runs before `Stage::Device` probing binds
/// anything, so a populate-time call alone would see an empty snapshot.
///
/// A binding removed after publication (`driver_match::detach`) loses its
/// links through the bus events `sysfs::pci_bus` follows.
pub fn publish_pci_driver_bindings() {
    // Bindings reported since the last apply (boot `probe_all`) land here
    // at the latest: the Late initcall is a fixed point outside any probe.
    pci_bus::apply_pending();
    publish_bindings();
}

fn publish_bindings() {
    let root = get_root();
    let bus = get_or_create_child(&root, "bus");
    let pci_bus = get_or_create_child(&bus, "pci");
    let drivers = get_or_create_child(&pci_bus, "drivers");
    let devices = get_or_create_child(&root, "devices");
    for (device, name) in narf_bus::bound_pci_devices_snapshot() {
        let narf_bus::BusKind::Pcie { addr, .. } = device.kind else {
            continue;
        };
        let host_name = pci_host_name(addr);
        let slot_name = pci_slot_name(addr);
        let pci_host = get_or_create_child(&devices, &host_name);
        let pci_device = get_or_create_child(&pci_host, &slot_name);
        let driver = get_or_create_child(&drivers, name);
        driver.add_symlink(
            slot_name.clone(),
            format!("../../../../devices/{host_name}/{slot_name}"),
        );
        pci_device.add_symlink("driver", format!("../../../bus/pci/drivers/{name}"));
    }
}

/// `pm_wakeup_attr_group` (`drivers/base/power/sysfs.c`) in a device's
/// `power/` directory, merged while the device can wake
/// (`wakeup_sysfs_add`) and removed when it no longer can
/// (`wakeup_sysfs_remove`): `wakeup` (read-write) and the wakeup-source
/// statistics, each an empty line without a source. As in Linux,
/// `wakeup_abort_count` shows `wakeup_count`.
pub fn pm_wakeup_attr_group(
    kobj: &Arc<Kobject>,
    device: narf_bus::wakeup::WakeupDevice,
    capable: bool,
) {
    const NAMES: [&str; 9] = [
        "wakeup",
        "wakeup_count",
        "wakeup_active_count",
        "wakeup_abort_count",
        "wakeup_expire_count",
        "wakeup_active",
        "wakeup_total_time_ms",
        "wakeup_max_time_ms",
        "wakeup_last_time_ms",
    ];
    let power = get_or_create_child(kobj, "power");
    if !capable {
        for name in NAMES {
            kobject_remove_attr(&power, name);
        }
        return;
    }
    kobject_add_writable_attr(
        &power,
        "wakeup",
        move || narf_bus::wakeup::wakeup_show(device),
        move |buf| {
            narf_bus::wakeup::wakeup_store(device, buf).map_err(|_| crate::FsError::InvalidData)
        },
    );
    fn stat(
        device: narf_bus::wakeup::WakeupDevice,
        f: fn(&narf_bus::wakeup::WakeupStats) -> u64,
    ) -> impl Fn() -> String + Send + Sync + 'static {
        move || {
            narf_bus::wakeup::wakeup_stats(device)
                .map_or_else(|| String::from("\n"), |s| format!("{}\n", f(&s)))
        }
    }
    kobject_add_attr(&power, "wakeup_count", stat(device, |s| s.wakeup_count));
    kobject_add_attr(
        &power,
        "wakeup_active_count",
        stat(device, |s| s.active_count),
    );
    kobject_add_attr(
        &power,
        "wakeup_abort_count",
        stat(device, |s| s.wakeup_count),
    );
    kobject_add_attr(
        &power,
        "wakeup_expire_count",
        stat(device, |s| s.expire_count),
    );
    kobject_add_attr(
        &power,
        "wakeup_active",
        stat(device, |s| u64::from(s.active)),
    );
    kobject_add_attr(
        &power,
        "wakeup_total_time_ms",
        stat(device, |s| s.total_time_ns / 1_000_000),
    );
    kobject_add_attr(
        &power,
        "wakeup_max_time_ms",
        stat(device, |s| s.max_time_ns / 1_000_000),
    );
    kobject_add_attr(
        &power,
        "wakeup_last_time_ms",
        stat(device, |s| s.last_time_ns / 1_000_000),
    );
}

/// `dpm_sysfs_wakeup_change` for a PCI function already in sysfs.
fn pci_wakeup_sysfs_change(device: &narf_bus::BusDevice, capable: bool) {
    let narf_bus::BusKind::Pcie { addr, .. } = device.kind else {
        return;
    };
    let Some(kobj) = get_root()
        .get_child("devices")
        .and_then(|d| d.get_child(&pci_host_name(addr)))
        .and_then(|h| h.get_child(&pci_slot_name(addr)))
    else {
        return;
    };
    pm_wakeup_attr_group(&kobj, device.into(), capable);
}

/// `/sys/class/wakeup/wakeup<id>` (`drivers/base/power/wakeup_stats.c`
/// `wakeup_source_device_create` / `wakeup_source_sysfs_remove`): one node
/// per attached wakeup source with `name`, `active_count`, `event_count`,
/// `wakeup_count`, `expire_count`, `relax_count`, `active_time_ms`,
/// `total_time_ms`, `max_time_ms`, `last_change_ms` and
/// `prevent_suspend_time_ms` (0: no autosleep), plus `device` (the PCI
/// function, platform device, ACPI device object or USB device) and
/// `subsystem` links.
/// NARF keeps the node in the class directory instead of below the device.
fn wakeup_class_change(device: narf_bus::wakeup::WakeupDevice, id: u32, add: bool) {
    use narf_bus::wakeup::WakeupDevice;
    let class = class_register("wakeup");
    let name = format!("wakeup{id}");
    if !add {
        class.remove_child(&name);
        return;
    }
    let node = class_device_register(class, &name);
    node.add_symlink("subsystem", "../../../class/wakeup");
    kobject_add_attr(&node, "name", move || {
        narf_bus::wakeup::wakeup_source(device).map_or_else(String::new, |(_, n)| format!("{n}\n"))
    });
    fn stat(
        device: WakeupDevice,
        f: fn(&narf_bus::wakeup::WakeupStats, u64) -> u64,
    ) -> impl Fn() -> String + Send + Sync + 'static {
        move || {
            let now = narf_time::monotonic_ns();
            narf_bus::wakeup::wakeup_stats(device)
                .map_or_else(String::new, |s| format!("{}\n", f(&s, now)))
        }
    }
    kobject_add_attr(&node, "active_count", stat(device, |s, _| s.active_count));
    kobject_add_attr(&node, "event_count", stat(device, |s, _| s.event_count));
    kobject_add_attr(&node, "wakeup_count", stat(device, |s, _| s.wakeup_count));
    kobject_add_attr(&node, "expire_count", stat(device, |s, _| s.expire_count));
    kobject_add_attr(&node, "relax_count", stat(device, |s, _| s.relax_count));
    kobject_add_attr(
        &node,
        "active_time_ms",
        stat(device, |s, now| {
            if s.active {
                now.saturating_sub(s.last_time_ns) / 1_000_000
            } else {
                0
            }
        }),
    );
    kobject_add_attr(
        &node,
        "total_time_ms",
        stat(device, |s, now| {
            let active = if s.active {
                now.saturating_sub(s.last_time_ns)
            } else {
                0
            };
            (s.total_time_ns + active) / 1_000_000
        }),
    );
    kobject_add_attr(
        &node,
        "max_time_ms",
        stat(device, |s, now| {
            let active = if s.active {
                now.saturating_sub(s.last_time_ns)
            } else {
                0
            };
            s.max_time_ns.max(active) / 1_000_000
        }),
    );
    kobject_add_attr(
        &node,
        "last_change_ms",
        stat(device, |s, _| s.last_time_ns / 1_000_000),
    );
    kobject_add_attr(&node, "prevent_suspend_time_ms", stat(device, |_, _| 0));
    let parent = match device {
        WakeupDevice::Bus(narf_bus::BusAddr::Pcie(addr)) => {
            format!("devices/{}/{}", pci_host_name(addr), pci_slot_name(addr))
        }
        WakeupDevice::Platform(name) if name.starts_with("serio") => {
            format!("bus/serio/devices/{name}")
        }
        WakeupDevice::Platform(name) => format!("bus/platform/devices/{name}"),
        WakeupDevice::Acpi(name) => format!("bus/acpi/devices/{name}"),
        WakeupDevice::Usb(name) => format!("bus/usb/devices/{name}"),
        WakeupDevice::I2c(name) => format!("bus/i2c/devices/{name}"),
        WakeupDevice::Bus(_) => return,
    };
    node.add_symlink("device", format!("../../../{parent}"));
}

/// Populate the canonical PCIe sysfs projection from the bus registry.
///
/// Every discovered function gets one real kobject beneath
/// `/sys/devices/pci<segment>:<bus>/<BDF>/`, a discovery link in
/// `/sys/bus/pci/devices/`, and a read-only `config` binary attribute backed
/// by the function's mapped ECAM page. Device-class bridges (DRM, net, …)
/// extend these exact kobjects with their class-specific children; they must
/// not create synthetic PCI identities or config data.
pub fn populate_pci_devices() {
    populate_pci(None);
}

/// `device_add` for one function the bus added after boot: its kobject,
/// attributes and bus link only; no other function is touched.
pub(crate) fn populate_pci_function(addr: narf_bus::BusAddr) {
    populate_pci(Some(addr));
}

fn populate_pci(only: Option<narf_bus::BusAddr>) {
    // A driver that publishes a device of its own has this run first. The
    // attributes of the function are the kernel's all the same, and so is the
    // memory behind them.
    let _kernel = narf_scheduler::domain_scope::KernelWorkScope::enter();
    if only.is_none() {
        narf_bus::wakeup::set_sysfs_hook(pci_wakeup_sysfs_change);
        // wakeup_sources_sysfs_init: the class, and the sources attached so far.
        let _ = class_register("wakeup");
        narf_bus::wakeup::set_class_hook(wakeup_class_change);
        for (device, id) in narf_bus::wakeup::wakeup_sources() {
            wakeup_class_change(device, id, true);
        }
    }
    let root = get_root();
    let devices = get_or_create_child(&root, "devices");
    let bus = get_or_create_child(&root, "bus");
    let pci_bus = get_or_create_child(&bus, "pci");
    let pci_devices = get_or_create_child(&pci_bus, "devices");

    for device in narf_bus::snapshot() {
        let narf_bus::BusKind::Pcie { addr, cfg_phys } = device.kind else {
            continue;
        };
        if only.is_some_and(|a| a != device.addr) {
            continue;
        }

        let host_name = pci_host_name(addr);
        let slot_name = pci_slot_name(addr);
        let pci_host = get_or_create_child(&devices, &host_name);
        let pci_device = get_or_create_child(&pci_host, &slot_name);

        let vendor = device.id.vendor;
        kobject_add_attr(&pci_device, "vendor", move || format!("0x{vendor:04x}\n"));
        let device_id = device.id.device;
        kobject_add_attr(&pci_device, "device", move || {
            format!("0x{device_id:04x}\n")
        });
        let subsystem_vendor = device.id.subsystem_vendor;
        kobject_add_attr(&pci_device, "subsystem_vendor", move || {
            format!("0x{subsystem_vendor:04x}\n")
        });
        let subsystem_device = device.id.subsystem_id;
        kobject_add_attr(&pci_device, "subsystem_device", move || {
            format!("0x{subsystem_device:04x}\n")
        });
        let class = device.id.class;
        kobject_add_attr(&pci_device, "class", move || format!("0x{class:06x}\n"));
        // `modalias` (uevent already carries the same string) and `irq`
        // are cheap identity reads; `resource` is sized once — the
        // `read_bar` ritual must not re-run on every re-populate.
        let modalias = pci_modalias(&device);
        kobject_add_attr(&pci_device, "modalias", move || format!("{modalias}\n"));
        let irq = pci_irq_line(&device);
        kobject_add_attr(&pci_device, "irq", move || format!("{irq}\n"));
        if !pci_device.has_attr("resource") {
            let resource = pci_resource_body(&device);
            kobject_add_attr(&pci_device, "resource", move || resource.clone());
        }
        add_writable_uevent(&pci_device, pci_uevent_body(&device, &slot_name));
        pci_device.add_symlink("subsystem", "../../../bus/pci");
        if narf_bus::wakeup::device_can_wakeup(&device) {
            pm_wakeup_attr_group(&pci_device, (&device).into(), true);
        }
        pci_hooks::run(&pci_device, device);
        pci_dev::populate(&pci_device, device);

        kobject_add_bin_attr(
            &pci_device,
            "config",
            Arc::new(move |offset, buf| pci_config_read(cfg_phys, offset, buf)),
        );
        pci_devices.add_symlink(
            slot_name,
            format!("../../../devices/{host_name}/{}", pci_slot_name(addr)),
        );
    }
    if only.is_none() {
        publish_bindings();
        pci_bus::populate();
    }
}

/// Queue an ADD uevent for every canonical block-device node.
///
/// Boot calls this after [`populate_block_class`] but before PID 1. This gives
/// the udev daemon's bounded boot replay the EFI System Partition's canonical
/// `/sys/devices/...` event even if the early userspace trigger helper cannot
/// run. Re-emitting ADD is safe because udev's device-database update is
/// idempotent.
///
/// A device-mapper mapping the kernel activated at boot
/// ([`crate::device_mapper::activate_boot_root`]) is followed by its resume
/// CHANGE, as `dm_create` (ADD) and `do_resume` (CHANGE + `DM_COOKIE`) order
/// them on Linux.
pub fn emit_block_device_add_events() -> usize {
    BLOCK_ADDS_EMITTED.store(true, core::sync::atomic::Ordering::Release);
    let mut count = 0;
    for entry in narf_block::block_devices() {
        if let Some(kobj) = block_kobject(&entry) {
            kobject_emit_uevent(&kobj, UeventAction::Add);
            count += 1;
            emit_dm_activation(&kobj, entry.name);
        }
    }
    count
}

/// Set once boot has queued the block ADD events (the coldplug window).
static BLOCK_ADDS_EMITTED: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);

/// `device_add_disk`: tell udev about the disk `name`, which
/// [`refresh_block_devices`] published. Before boot has queued the block ADD
/// events, it is announced with them.
pub(crate) fn block_device_added(name: &str) {
    if BLOCK_ADDS_EMITTED.load(core::sync::atomic::Ordering::Acquire) {
        emit_block_event(name, UeventAction::Add);
    }
}

/// `del_gendisk`: the disk `name` is about to go.
pub(crate) fn block_device_removed(name: &str) {
    emit_block_event(name, UeventAction::Remove);
}

fn emit_block_event(name: &str, action: UeventAction) {
    let registered = narf_block::block_devices();
    if let Some(kobj) = registered
        .iter()
        .find(|entry| entry.name == name)
        .and_then(block_kobject)
    {
        kobject_emit_uevent(&kobj, action);
    }
}

/// The canonical `/sys/devices/...` kobject of `entry`.
fn block_kobject(entry: &narf_block::RegisteredBlockDevice) -> Option<Arc<Kobject>> {
    published_block(entry.name)
}

/// The kobject of the published block device `name`.
fn published_block(name: &str) -> Option<Arc<Kobject>> {
    let (name, dir, parent) = BLOCK_PUBLICATION
        .lock()
        .get_key_value(name)
        .map(|(name, shown)| (*name, String::from(shown.dir.as_str()), shown.parent))?;
    let devices = get_root().get_child("devices")?;
    block_node(&devices, &dir, name, parent)
}

/// The kobjects of `disk`'s partitions, to be taken before a change for
/// [`partitions_changed`]: anyone may refresh the tree as soon as a partition
/// is gone.
pub(crate) fn partition_nodes(disk: &str) -> Vec<Arc<Kobject>> {
    let names: Vec<&'static str> = BLOCK_PUBLICATION
        .lock()
        .iter()
        .filter(|(_, shown)| shown.parent == Some(disk))
        .map(|(name, _)| *name)
        .collect();
    names.into_iter().filter_map(published_block).collect()
}

/// The partitions of `disk` changed: REMOVE for those that went, CHANGE for
/// the disk when it was read again and has a table, ADD for those that came
/// (`bdev_disk_changed`). Before boot queues the block ADD events only the
/// tree is brought up to date, and theirs go out with the others. `before` is
/// what [`partition_nodes`] gave.
pub(crate) fn partitions_changed(
    disk: &str,
    before: &[Arc<Kobject>],
    change: &narf_block::registry::PartitionChange,
) {
    // The nodes in /dev go too, and with them what was set on them.
    for entry in &change.removed {
        crate::devfs_block::forget_block_attrs(entry.name);
    }
    let announce = BLOCK_ADDS_EMITTED.load(core::sync::atomic::Ordering::Acquire);
    if announce {
        let gone = |node: &&Arc<Kobject>| change.removed.iter().any(|e| e.name == node.name());
        for kobj in before.iter().filter(gone) {
            kobject_emit_uevent(kobj, UeventAction::Remove);
        }
    }
    refresh_block_devices();
    if !announce {
        return;
    }
    if change.table {
        if let Some(kobj) = published_block(disk) {
            kobject_emit_uevent(&kobj, UeventAction::Change);
        }
    }
    for added in &change.added {
        if let Some(kobj) = published_block(added.name) {
            kobject_emit_uevent(&kobj, UeventAction::Add);
        }
    }
}

/// Linux `do_resume` → `dm_kobject_uevent(md, KOBJ_CHANGE, cookie)`: the
/// CHANGE carrying `DM_COOKIE` that `10-dm.rules` acts on, emitted once.
fn emit_dm_activation(kobj: &Kobject, registry_name: &str) {
    if let Some(cookie) = crate::device_mapper::take_activation_cookie(registry_name) {
        let cookie = format!("{cookie}");
        kobject_emit_uevent_env(kobj, UeventAction::Change, &[("DM_COOKIE", &cookie)]);
    }
}

/// Linux `dm_kobject_uevent`: announce `action` on mapping `registry_name`,
/// with the ioctl's udev `cookie` unless 0, and `RESIZE=1` when the mapping
/// changed size. Returns whether the device was there to announce.
pub(crate) fn dm_uevent(
    registry_name: &str,
    action: UeventAction,
    cookie: u32,
    resized: bool,
) -> bool {
    let cookie = (cookie != 0).then(|| format!("{cookie}"));
    let mut env = Vec::new();
    if let Some(cookie) = &cookie {
        env.push(("DM_COOKIE", cookie.as_str()));
    }
    if resized {
        env.push(("RESIZE", "1"));
    }
    block_uevent(registry_name, action, &env)
}

/// Emit `action` with the variables `env` for the registered block device
/// `registry_name`. Returns whether it was there.
pub(crate) fn block_uevent(
    registry_name: &str,
    action: UeventAction,
    env: &[(&str, &str)],
) -> bool {
    let Some(kobj) = narf_block::block_devices()
        .iter()
        .find(|entry| entry.name == registry_name)
        .and_then(block_kobject)
    else {
        return false;
    };
    kobject_emit_uevent_env(&kobj, action, env);
    true
}

/// A boot-activated mapping `registry_name` was published. Before boot
/// queues the block ADD events, its ADD and resume CHANGE go out with them,
/// in order; afterwards (a root mounted later) they go out now.
pub fn dm_activated(registry_name: &str) {
    if !BLOCK_ADDS_EMITTED.load(core::sync::atomic::Ordering::Acquire) {
        return;
    }
    let Some(entry) = narf_block::block_devices()
        .into_iter()
        .find(|e| e.name == registry_name)
    else {
        return;
    };
    if let Some(kobj) = block_kobject(&entry) {
        kobject_emit_uevent(&kobj, UeventAction::Add);
        emit_dm_activation(&kobj, registry_name);
    }
}

// Lock order: NET_PUBLICATION -> IFACES (via `net_snapshots` / `net_snapshot`).
// Callers in `narf-net` must release `IFACES` before invoking sysfs sync hooks.
/// The network namespaces and names that the interfaces are published under, by
/// their [`NetIfaceInfo::key`].
static NET_PUBLICATION: IrqSafeSpinLock<TcbMap<ArenaString, (u64, ArenaString)>> =
    IrqSafeSpinLock::new(TcbMap::new());

/// The network stack's `queues/rx-<n>/` attributes (Linux
/// `net-sysfs.c` `rx_queue_default_groups`: `rps_cpus`, `rps_flow_cnt`):
/// the device's RX queue count (`real_num_rx_queues`) and show / store by
/// `(device, queue, attribute)`; a store returns the positive Linux errno.
/// `added(device, queue)` runs for each `rx-<n>` directory created
/// (`rx_queue_add_kobject` → `rx_queue_default_mask`).
#[derive(Clone, Copy, Debug)]
pub struct NetRxQueueHooks {
    pub count: fn(&str) -> u16,
    pub show: fn(&str, u16, &str) -> String,
    pub store: fn(&str, u16, &str, &[u8]) -> Result<(), i32>,
    pub added: fn(&str, u16),
}

static NET_RX_QUEUE_HOOKS: IrqSafeSpinLock<Option<NetRxQueueHooks>> = IrqSafeSpinLock::new(None);

/// Install the `queues/rx-<n>/` hooks and add the directories to every
/// network device already published.
pub fn install_net_rx_queue_hooks(hooks: NetRxQueueHooks) {
    *NET_RX_QUEUE_HOOKS.lock() = Some(hooks);
    for info in net_snapshots() {
        sync_net_iface(&info.key, false);
    }
}

/// The `FsError` for the positive Linux errno a `queues/rx-<n>/` store
/// returned, so `write(2)` reports it unchanged: `bitmap_parse`'s
/// `-EOVERFLOW` for a mask wider than `nr_cpumask_bits` (`store_rps_map`),
/// `kstrtoul`'s `-ERANGE` (`store_rps_dev_flow_table_cnt`), the `-EPERM`
/// of `!capable(CAP_NET_ADMIN)`.
pub(crate) fn net_rx_queue_errno(errno: i32) -> FsError {
    match errno {
        1 => FsError::OperationNotPermitted,
        12 => FsError::OutOfMemory,
        19 => FsError::NoDevice,
        34 => FsError::OutOfRange,
        75 => FsError::Overflow,
        _ => FsError::InvalidData,
    }
}

/// `net_rx_queue_update_kobjects(dev, old, real_num_rx_queues)` under
/// `kobj`: `rx_queue_add_kobject` for each RX queue of `name` that has no
/// directory yet (the stack then applies `rps_default_mask`), and the
/// `rx-<n>` directories at or past the count are removed (a channel
/// change lowered it). Other entries of `queues/` are left alone. `moved` is a
/// device under another name or in another namespace: its queues are the same.
fn add_net_rx_queues(kobj: &Arc<Kobject>, name: &str, moved: bool) {
    let Some(hooks) = *NET_RX_QUEUE_HOOKS.lock() else {
        return;
    };
    let queues = get_or_create_child(kobj, "queues");
    let count = (hooks.count)(name);
    for child in queues.child_names() {
        let stale = child
            .strip_prefix("rx-")
            .and_then(|n| n.parse::<u16>().ok())
            .is_some_and(|n| n >= count);
        if stale {
            queues.remove_child(&child);
        }
    }
    for q in 0..count {
        let dir = format!("rx-{q}");
        let created = queues.get_child(&dir).is_none();
        let rx = get_or_create_child(&queues, &dir);
        if created && !moved {
            (hooks.added)(name, q);
        }
        for attr in ["rps_cpus", "rps_flow_cnt"] {
            let (show_name, store_name) = (String::from(name), String::from(name));
            kobject_add_writable_attr(
                &rx,
                attr,
                move || (hooks.show)(&show_name, q, attr),
                move |data: &[u8]| {
                    (hooks.store)(&store_name, q, attr, data).map_err(net_rx_queue_errno)
                },
            );
        }
    }
}

/// The network stack's `queues/tx-<n>/` attributes (Linux
/// `net-sysfs.c`: the `dql_group` under `byte_queue_limits/` —
/// `hold_time`, `inflight`, `limit`, `limit_max`, `limit_min`,
/// `stall_cnt`, `stall_max`, `stall_thrs` — and the queue's own
/// `xps_cpus`, `xps_rxqs` and `tx_maxrate`): the device's TX queue
/// count and show / store by `(device, queue, attribute)`; a store
/// returns the positive Linux errno.
#[derive(Clone, Copy, Debug)]
pub struct NetTxQueueHooks {
    pub count: fn(&str) -> u16,
    pub show: fn(&str, u16, &str) -> String,
    pub store: fn(&str, u16, &str, &[u8]) -> Result<(), i32>,
}

static NET_TX_QUEUE_HOOKS: IrqSafeSpinLock<Option<NetTxQueueHooks>> = IrqSafeSpinLock::new(None);

/// Install the `queues/tx-<n>/` hooks and add the directories to every
/// network device already published.
pub fn install_net_tx_queue_hooks(hooks: NetTxQueueHooks) {
    *NET_TX_QUEUE_HOOKS.lock() = Some(hooks);
    for info in net_snapshots() {
        sync_net_iface(&info.key, false);
    }
}

/// `netdev_queue_add_kobject` for each TX queue of `name` under
/// `kobj`: `sysfs_create_group(kobj, &dql_group)` under
/// `byte_queue_limits/` (`stall_cnt` and `inflight` read-only 0444,
/// the rest 0644) and the queue's `xps_cpus` / `xps_rxqs` /
/// `tx_maxrate` (0644, `tx_queue_default_groups`). The `tx-<n>`
/// directories at or past the count are removed (a channel change
/// lowered it), as `netdev_queue_update_kobjects` removes them.
fn add_net_tx_queues(kobj: &Arc<Kobject>, name: &str) {
    let Some(hooks) = *NET_TX_QUEUE_HOOKS.lock() else {
        return;
    };
    let count = (hooks.count)(name);
    if count == 0 {
        return;
    }
    let queues = get_or_create_child(kobj, "queues");
    for child in queues.child_names() {
        let stale = child
            .strip_prefix("tx-")
            .and_then(|n| n.parse::<u16>().ok())
            .is_some_and(|n| n >= count);
        if stale {
            queues.remove_child(&child);
        }
    }
    for q in 0..count {
        let tx = get_or_create_child(&queues, &format!("tx-{q}"));
        for attr in ["xps_cpus", "xps_rxqs", "tx_maxrate"] {
            let show_name = String::from(name);
            let store_name = String::from(name);
            kobject_add_writable_attr(
                &tx,
                attr,
                move || (hooks.show)(&show_name, q, attr),
                move |data: &[u8]| {
                    (hooks.store)(&store_name, q, attr, data).map_err(net_rx_queue_errno)
                },
            );
        }
        let bql = get_or_create_child(&tx, "byte_queue_limits");
        for (attr, writable) in [
            ("hold_time", true),
            ("inflight", false),
            ("limit", true),
            ("limit_max", true),
            ("limit_min", true),
            ("stall_cnt", false),
            ("stall_max", true),
            ("stall_thrs", true),
        ] {
            let show_name = String::from(name);
            let show = move || (hooks.show)(&show_name, q, attr);
            if !writable {
                kobject_add_attr_mode(&bql, attr, 0o444, show);
                continue;
            }
            let store_name = String::from(name);
            kobject_add_writable_attr(&bql, attr, show, move |data: &[u8]| {
                (hooks.store)(&store_name, q, attr, data).map_err(|errno| match errno {
                    1 => FsError::OperationNotPermitted,
                    19 => FsError::NoDevice,
                    // EINVAL, ERANGE.
                    _ => FsError::InvalidData,
                })
            });
        }
    }
}

/// [`get_or_create_child`] for the directory of a device of namespace `net_ns`.
fn get_or_create_net_child(parent: &Arc<Kobject>, name: &str, net_ns: u64) -> Arc<Kobject> {
    parent
        .get_child_in(name, net_ns)
        .unwrap_or_else(|| Kobject::new_child_in(parent.clone(), name, Some(net_ns)))
}

fn pci_net_dir(devices: &Arc<Kobject>, parent: &NetPciParent) -> Option<Arc<Kobject>> {
    let host_name = format!("pci{:04x}:{:02x}", parent.segment, parent.bus);
    let slot_name = format!(
        "{:04x}:{:02x}:{:02x}.{}",
        parent.segment, parent.bus, parent.device, parent.function
    );
    devices
        .get_child(&host_name)
        .and_then(|host| host.get_child(&slot_name))
        .and_then(|device| device.get_child("net"))
}

/// The directories that hold the net devices: `virtual/net`, and `net` of
/// each PCI function that has one.
fn net_dirs(devices: &Arc<Kobject>) -> Vec<Arc<Kobject>> {
    let virtual_net = devices
        .get_child("virtual")
        .and_then(|virtual_devices| virtual_devices.get_child("net"));
    let mut dirs: Vec<Arc<Kobject>> = virtual_net.into_iter().collect();
    let hosts = devices.children_now();
    for host in hosts
        .iter()
        .filter(|host| host.name.as_str().starts_with("pci"))
    {
        let functions = host.children_now();
        dirs.extend(functions.iter().filter_map(|dev| dev.get_child("net")));
    }
    dirs
}

/// The directories of the device `name` of namespace `net_ns`, each with its parent.
fn find_net_kobjects(
    devices: &Arc<Kobject>,
    net_ns: u64,
    name: &str,
) -> Vec<(Arc<Kobject>, Arc<Kobject>)> {
    net_dirs(devices)
        .into_iter()
        .filter_map(|dir| {
            let kobj = dir.get_child_in(name, net_ns)?;
            Some((dir, kobj))
        })
        .collect()
}

fn remove_phy0_if_unused(root: &Arc<Kobject>, devices: &Arc<Kobject>) {
    let net_has_phy80211 = |net: &Arc<Kobject>| {
        let devices = net.children_now();
        let mut here = devices.iter().filter(|kobj| kobj.is_in(0));
        here.any(|kobj| kobj.get_symlink("phy80211").is_some())
    };
    let still_used = devices.child_names().into_iter().any(|top_name| {
        if top_name == "virtual" {
            return devices
                .get_child("virtual")
                .and_then(|v| v.get_child("net"))
                .is_some_and(|net| net_has_phy80211(&net));
        }
        if !top_name.starts_with("pci") {
            return false;
        }
        devices.get_child(&top_name).is_some_and(|host| {
            host.child_names().into_iter().any(|slot_name| {
                host.get_child(&slot_name)
                    .and_then(|dev| dev.get_child("net"))
                    .is_some_and(|net| net_has_phy80211(&net))
            })
        })
    });
    if still_used {
        return;
    }
    let Some(class_ieee80211) = root
        .get_child("class")
        .and_then(|class| class.get_child("ieee80211"))
    else {
        return;
    };
    if let Some(phy0) = class_ieee80211.get_child("phy0") {
        kobject_emit_uevent(&phy0, UeventAction::Remove);
        class_ieee80211.remove_child("phy0");
    }
}

/// Populate `/sys/class/net/<iface>/` for every registered net interface.
/// Linux ref: `netdev_register_kobject` (net/core/net-sysfs.c:1814).
///
/// The net-interface data comes from the hook installed via
/// `install_net_snapshot_hook` — avoids a hard dep on `narf-net`.
pub fn populate_net_class() {
    let _settle = SettleRemovals::after_unlock();
    let mut published = NET_PUBLICATION.lock();
    let root = get_root();
    let class_net = {
        let class_dir = get_or_create_child(&root, "class");
        get_or_create_child(&class_dir, "net")
    };
    let devices = get_or_create_child(&root, "devices");
    let virtual_devices = get_or_create_child(&devices, "virtual");
    let virtual_net = get_or_create_child(&virtual_devices, "net");

    for info in net_snapshots() {
        published.insert(
            ArenaString::copy_from_str(&info.key),
            (info.net_ns, ArenaString::copy_from_str(&info.name)),
        );
        publish_net_iface_entry(
            &root,
            &class_net,
            &devices,
            &virtual_net,
            &info,
            false,
            false,
        );
    }
}

/// Install `/sys/class/net/bonding_masters` (Linux `bond_sysfs.c`):
/// show lists the bond devices of the network namespace whose sysfs this is,
/// store takes `+name`/`-name` there. The bond
/// state lives in `narf-net`; frame wires the callbacks here so
/// filesystem keeps no net dependency.
pub fn install_bonding_masters(
    show: fn(u64) -> String,
    store: fn(u64, &[u8]) -> Result<(), FsError>,
) {
    let root = get_root();
    let class_dir = get_or_create_child(&root, "class");
    let class_net = get_or_create_child(&class_dir, "net");
    kobject_add_net_attr(&class_net, "bonding_masters", show, store);
}

/// Per-bond `/sys/class/net/<bond>/bonding/*` hooks (frame wires
/// these to `narf-net` bonding show/store).
#[derive(Clone, Copy, Debug)]
pub struct BondingAttrHooks {
    /// Whether the device is a bond, from its registration on.
    pub is_bond: fn(&str) -> bool,
    /// The files (`per_bond_attrs`), each with whether it can be written.
    pub attrs: &'static [(&'static str, bool)],
    pub show: fn(&str, &str) -> Option<String>,
    pub store: fn(&str, &str, &[u8]) -> Result<(), crate::FsError>,
    /// `IFF_MASTER`, `IFF_SLAVE` and `IFF_NOARP` of a device's `dev->flags`.
    pub flags: fn(&str) -> u32,
    /// The files of a slave's `bonding_slave` (`slave_attrs`), read by slave
    /// and file.
    pub slave_attrs: &'static [&'static str],
    pub slave_show: fn(&str, &str) -> Option<String>,
}

static BONDING_ATTR_HOOKS: narf_lib::sync::IrqSafeSpinLock<Option<BondingAttrHooks>> =
    narf_lib::sync::IrqSafeSpinLock::new(None);

/// Install the per-bond bonding sysfs hooks.
pub fn install_bonding_attrs(hooks: BondingAttrHooks) {
    *BONDING_ATTR_HOOKS.lock() = Some(hooks);
}

/// The hooks, copied out: a store may create and delete interfaces, and that
/// comes back here to publish them.
pub(crate) fn bonding_attr_hooks() -> Option<BondingAttrHooks> {
    *BONDING_ATTR_HOOKS.lock()
}

/// What `/sys/class/net/<dev>` asks the network stack for (frame wires it to
/// `narf-net`). The devices go by their [`NetIfaceInfo::key`].
#[derive(Clone, Copy, Debug)]
pub struct NetDevAttrHooks {
    /// `dev_change_carrier` for the task that writes `carrier`.
    pub change_carrier: fn(&str, bool) -> Result<(), FsError>,
    /// A file of `tun_attr_group`; `None` for a device that is no tun or tap.
    pub tun_attr: fn(&str, &str) -> Option<String>,
}

static NET_DEV_ATTR_HOOKS: IrqSafeSpinLock<Option<NetDevAttrHooks>> = IrqSafeSpinLock::new(None);

/// Install the hooks of a network device's own files.
pub fn install_net_dev_attrs(hooks: NetDevAttrHooks) {
    *NET_DEV_ATTR_HOOKS.lock() = Some(hooks);
}

fn net_dev_attr_hooks() -> Option<NetDevAttrHooks> {
    *NET_DEV_ATTR_HOOKS.lock()
}

/// `tun_attr_group`.
fn publish_tun_attrs(kobj: &Arc<Kobject>, key: &str) {
    let show = |key: &str, attr| net_dev_attr_hooks().and_then(|hooks| (hooks.tun_attr)(key, attr));
    for attr in ["tun_flags", "owner", "group"] {
        if show(key, attr).is_some() {
            let key = String::from(key);
            kobject_add_attr(kobj, attr, move || show(&key, attr).unwrap_or_default());
        }
    }
}

/// `bond_prepare_sysfs_group`: the `bonding` group of a bond device.
fn publish_bonding_attrs(kobj: &Arc<Kobject>, name: &str) {
    let Some(hooks) = bonding_attr_hooks().filter(|hooks| (hooks.is_bond)(name)) else {
        return;
    };
    let bonding = get_or_create_child(kobj, "bonding");
    for &(attr, writable) in hooks.attrs {
        let bond_name = String::from(name);
        let show = move || {
            bonding_attr_hooks()
                .and_then(|hooks| (hooks.show)(&bond_name, attr))
                .unwrap_or_default()
        };
        if !writable {
            kobject_add_attr(&bonding, attr, show);
            continue;
        }
        let bond_name = String::from(name);
        kobject_add_writable_attr(&bonding, attr, show, move |buf: &[u8]| {
            let hooks = bonding_attr_hooks().ok_or(crate::FsError::NoDevice)?;
            (hooks.store)(&bond_name, attr, buf)
        });
    }
}

/// `bond_kobj_init`, `bond_sysfs_slave_add` and their undoing: the
/// `bonding_slave` directory of a device that is a bond's slave.
fn publish_bonding_slave(kobj: &Arc<Kobject>, key: &str) {
    const IFF_SLAVE: u32 = 0x800;
    let Some(hooks) = bonding_attr_hooks() else {
        return;
    };
    if (hooks.flags)(key) & IFF_SLAVE == 0 {
        kobj.remove_child("bonding_slave");
        return;
    }
    let dir = get_or_create_child(kobj, "bonding_slave");
    for &attr in hooks.slave_attrs {
        let slave = String::from(key);
        kobject_add_attr(&dir, attr, move || {
            bonding_attr_hooks()
                .and_then(|hooks| (hooks.slave_show)(&slave, attr))
                .unwrap_or_default()
        });
    }
}

/// The device of this [`NetIfaceInfo::key`] became a bond's slave or stopped
/// being one.
pub fn sync_bonding_slave(key: &str) {
    sync_net_kobjects(key, |_, kobj| publish_bonding_slave(kobj, key));
}

/// Call `publish` with `/sys/devices` and each directory that device `key` is
/// published in.
fn sync_net_kobjects(key: &str, publish: impl Fn(&Arc<Kobject>, &Arc<Kobject>)) {
    let _settle = SettleRemovals::after_unlock();
    let published = NET_PUBLICATION.lock();
    let Some((net_ns, name)) = published.get(key) else {
        return;
    };
    let Some(devices) = get_root().get_child("devices") else {
        return;
    };
    for (_, kobj) in find_net_kobjects(&devices, *net_ns, name.as_str()) {
        publish(&devices, &kobj);
    }
}

/// `/sys/class/net/<port>/brport/*` and `/sys/class/net/<bridge>/bridge/*` hooks
/// (frame wires these to `narf-net`'s bridge). They call devices by their
/// [`NetIfaceInfo::key`].
#[derive(Clone, Copy, Debug)]
pub struct BridgePortHooks {
    pub is_bridge: fn(&str) -> bool,
    /// The bridge that a device is a port of.
    pub bridge_of: fn(&str) -> Option<String>,
    /// The files of a port (`brport_attrs`), each with its mode.
    pub attrs: &'static [(&'static str, u16)],
    /// `None` for a file that cannot be read.
    pub show: fn(&str, &str) -> Option<String>,
    pub store: fn(&str, &str, &[u8]) -> Result<(), crate::FsError>,
    /// The files of a bridge (`bridge_attrs`), likewise.
    pub bridge_attrs: &'static [(&'static str, u16)],
    pub bridge_show: fn(&str, &str) -> Option<String>,
    pub bridge_store: fn(&str, &str, &[u8]) -> Result<(), crate::FsError>,
    /// `brforward`: the forwarding table of a bridge from this byte on.
    pub bridge_forward: BridgeForwardFn,
}

/// What reads a forwarding table into a buffer.
type BridgeForwardFn = fn(&str, u64, &mut [u8]) -> Result<usize, crate::FsError>;

static BRIDGE_PORT_HOOKS: narf_lib::sync::IrqSafeSpinLock<Option<BridgePortHooks>> =
    narf_lib::sync::IrqSafeSpinLock::new(None);

/// Install the bridge port sysfs hooks, returning the ones before them.
pub fn install_bridge_port_attrs(hooks: Option<BridgePortHooks>) -> Option<BridgePortHooks> {
    core::mem::replace(&mut *BRIDGE_PORT_HOOKS.lock(), hooks)
}

fn bridge_port_hooks() -> Option<BridgePortHooks> {
    *BRIDGE_PORT_HOOKS.lock()
}

/// The files `attrs`, each with its mode, of the directory `dir` that the bridge
/// or the port `key` has; `show` and `store` pick what the hooks have for them.
fn publish_bridge_attrs(
    dir: &Arc<Kobject>,
    key: &str,
    attrs: &'static [(&'static str, u16)],
    show: fn(&BridgePortHooks) -> BridgeShowFn,
    store: fn(&BridgePortHooks) -> BridgeStoreFn,
) {
    for &(attr, mode) in attrs {
        dir.modes.lock().insert(attr, mode);
        let of = String::from(key);
        let show = move || {
            bridge_port_hooks()
                .and_then(|hooks| show(&hooks)(&of, attr))
                .ok_or(FsError::InvalidData)
        };
        if mode & 0o200 == 0 {
            kobject_add_fallible_attr(dir, attr, show);
            continue;
        }
        let of = String::from(key);
        kobject_add_fallible_writable_attr(dir, attr, show, move |buf: &[u8]| {
            let hooks = bridge_port_hooks().ok_or(FsError::NoDevice)?;
            store(&hooks)(&of, attr, buf)
        });
    }
}

/// What [`BridgePortHooks`] has to show a file.
type BridgeShowFn = fn(&str, &str) -> Option<String>;

/// What [`BridgePortHooks`] has to store a file.
type BridgeStoreFn = fn(&str, &str, &[u8]) -> Result<(), crate::FsError>;

/// `br_sysfs_addbr` (its `bridge` and `brif`), `br_sysfs_addif` and the end of a
/// port: the directory `brport` of a port with a link to its bridge, and a link
/// to it in the bridge's `brif`.
fn publish_bridge_port(devices: &Arc<Kobject>, kobj: &Arc<Kobject>, key: &str) {
    let Some(hooks) = bridge_port_hooks() else {
        return;
    };
    if (hooks.is_bridge)(key) {
        let dir = get_or_create_child(kobj, "bridge");
        publish_bridge_attrs(
            &dir,
            key,
            hooks.bridge_attrs,
            |hooks| hooks.bridge_show,
            |hooks| hooks.bridge_store,
        );
        // `bridge_forward`, beside that directory.
        let of = String::from(key);
        let read = move |offset: u64, buf: &mut [u8]| {
            let hooks = bridge_port_hooks().ok_or(FsError::NoDevice)?;
            (hooks.bridge_forward)(&of, offset, buf)
        };
        kobject_add_bin_attr(kobj, "brforward", Arc::new(|_, _| 0));
        let ops = bin_ops::BinOps {
            read: Some(Arc::new(read)),
            ..Default::default()
        };
        bin_ops::set(kobj, "brforward", ops);
        let _ = get_or_create_child(kobj, "brif");
    }
    let Some(bridge) = (hooks.bridge_of)(key) else {
        kobj.remove_child("brport");
        return;
    };
    let dir = get_or_create_child(kobj, "brport");
    publish_bridge_attrs(
        &dir,
        key,
        hooks.attrs,
        |hooks| hooks.show,
        |hooks| hooks.store,
    );
    let Some(bridge) = net_snapshot(&bridge) else {
        return;
    };
    for (_, bridge) in find_net_kobjects(devices, bridge.net_ns, &bridge.name) {
        dir.add_symlink("bridge", relative_path(&dir.path(), &bridge.path()));
        let brif = get_or_create_child(&bridge, "brif");
        brif.add_symlink(kobj.name.as_str(), relative_path(&brif.path(), &dir.path()));
    }
}

/// Take the port `name` of namespace `net_ns` out of the `brif` that has it:
/// its former bridge is not known.
fn unlink_bridge_port(devices: &Arc<Kobject>, net_ns: u64, name: &str) {
    for dir in net_dirs(devices) {
        let devices = dir.children_now();
        let there = devices.iter().filter(|dev| dev.is_in(net_ns));
        for brif in there.filter_map(|dev| dev.get_child("brif")) {
            brif.remove_symlink(name);
        }
    }
}

/// The device of this [`NetIfaceInfo::key`] became a bridge or a bridge port,
/// or stopped being one, or its bridge has another name.
pub fn sync_bridge_port(key: &str) {
    sync_net_kobjects(key, |devices, kobj| {
        unlink_bridge_port(devices, kobj.net_ns.unwrap_or(0), &kobj.name);
        publish_bridge_port(devices, kobj, key);
    });
}

/// Hook type: the adjacency links (`upper_<name>`, `lower_<name>`, `master`) of
/// the device of a [`NetIfaceInfo::key`], each with the [`NetIfaceInfo::name`] of
/// the device of the same network namespace that it leads to.
///
/// They come in pieces: a spinlock is held, and programs make as many as they like.
type NetLinksFn = fn(&str) -> TcbChunks<(String, String)>;

static NET_LINKS_HOOK: narf_lib::sync::IrqSafeSpinLock<Option<NetLinksFn>> =
    narf_lib::sync::IrqSafeSpinLock::new(None);

/// Install what tells the adjacency links of a device, returning the one
/// before it.
pub fn install_net_links_hook(links: Option<NetLinksFn>) -> Option<NetLinksFn> {
    core::mem::replace(&mut *NET_LINKS_HOOK.lock(), links)
}

/// The target `sysfs_create_link` gives a link in directory `from` to `to`.
fn relative_path(from: &str, to: &str) -> String {
    let from: Vec<&str> = from.split('/').collect();
    let to: Vec<&str> = to.split('/').collect();
    let common = from.iter().zip(&to).take_while(|(a, b)| a == b).count();
    let mut path = "../".repeat(from.len() - common);
    path.push_str(&to[common..].join("/"));
    path
}

/// `netdev_adjacent_sysfs_add` / `netdev_adjacent_sysfs_del`: the links in
/// the directory of device `key` as its neighbours are now.
fn publish_net_links(devices: &Arc<Kobject>, kobj: &Arc<Kobject>, key: &str) {
    let hook = *NET_LINKS_HOOK.lock();
    let Some(links_of) = hook else {
        return;
    };
    let links: BTreeMap<String, String> = links_of(key).into_iter().collect();
    for old in kobj.symlinks_now() {
        let adjacent = old == "master" || old.starts_with("upper_") || old.starts_with("lower_");
        if adjacent && !links.contains_key(&old) {
            kobj.remove_symlink(&old);
        }
    }
    if links.is_empty() {
        return;
    }
    // A bond has one link per slave, and interrupts are off here: one pass
    // over the net devices finds all targets.
    let mut wanted: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (link, device) in links {
        wanted.entry(device).or_default().push(link);
    }
    let from = kobj.path();
    for dir in net_dirs(devices) {
        let targets = dir.children_now();
        for target in targets.iter().filter(|dev| dev.net_ns == kobj.net_ns) {
            let Some(links) = wanted.get(target.name.as_str()) else {
                continue;
            };
            let path = relative_path(&from, &target.path());
            for link in links {
                kobj.add_symlink(link.as_str(), path.as_str());
            }
        }
    }
}

/// The neighbours of the device of this [`NetIfaceInfo::key`], or their names,
/// changed.
pub fn sync_net_links(key: &str) {
    sync_net_kobjects(key, |devices, kobj| publish_net_links(devices, kobj, key));
}

/// Synchronize sysfs `/sys/class/net/<name>` and its canonical `/sys/devices/...`
/// kobject for an interface registered or updated after boot (for example
/// async-firmware wireless radios), optionally emitting `ADD`/`CHANGE` (or
/// `REMOVE` if absent) uevents. One that got another name moves there
/// (`device_rename`), and one that went to another network namespace is removed
/// from the old one and new in the other. `key` is [`NetIfaceInfo::key`].
pub fn sync_net_iface(key: &str, emit: bool) {
    let _settle = SettleRemovals::after_unlock();
    let mut published = NET_PUBLICATION.lock();
    let Some(info) = net_snapshot(key) else {
        unpublish_net_iface_locked(&mut published, key, emit);
        return;
    };
    let root = get_root();
    let class_net = {
        let class_dir = get_or_create_child(&root, "class");
        get_or_create_child(&class_dir, "net")
    };
    let devices = get_or_create_child(&root, "devices");
    let virtual_devices = get_or_create_child(&devices, "virtual");
    let virtual_net = get_or_create_child(&virtual_devices, "net");
    let publish = |emit, moved| {
        publish_net_iface_entry(
            &root,
            &class_net,
            &devices,
            &virtual_net,
            &info,
            emit,
            moved,
        );
    };
    let before = published.get(key).cloned();
    let now = (info.net_ns, ArenaString::copy_from_str(&info.name));
    let Some(before) = before.filter(|before| *before != now) else {
        published.insert(ArenaString::copy_from_str(&info.key), now);
        publish(emit, false);
        return;
    };
    if before.0 != info.net_ns {
        // `__dev_change_net_namespace`: KOBJ_REMOVE there, KOBJ_ADD here.
        unpublish_net_iface_locked(&mut published, key, emit);
        published.insert(ArenaString::copy_from_str(&info.key), now);
        publish(emit, true);
        return;
    }
    let (net_ns, old) = before;
    published.insert(ArenaString::copy_from_str(&info.key), now);
    class_net.remove_net_symlink(&old, net_ns);
    unlink_bridge_port(&devices, net_ns, &old);
    let from = find_net_kobjects(&devices, net_ns, &old)
        .into_iter()
        .next()
        .map(|(net_dir, kobj)| {
            net_dir.remove_child_in(&old, net_ns);
            kobj.path()
        });
    publish(false, true);
    // `kobject_rename`: "DEVPATH_OLD=%s" with KOBJ_MOVE.
    let Some(from) = from.filter(|_| emit) else {
        return;
    };
    let from = from.strip_prefix("/sys").unwrap_or(&from);
    for (_, kobj) in find_net_kobjects(&devices, net_ns, &info.name) {
        kobject_emit_uevent_env(&kobj, UeventAction::Move, &[("DEVPATH_OLD", from)]);
    }
}

/// Remove a network interface's `/sys/class/net/<name>` symlink and canonical
/// `/sys/devices/.../net/<name>` kobject, emitting a `REMOVE` uevent. `key` is
/// [`NetIfaceInfo::key`].
pub fn unpublish_net_iface(key: &str) {
    let _settle = SettleRemovals::after_unlock();
    let mut published = NET_PUBLICATION.lock();
    unpublish_net_iface_locked(&mut published, key, true);
}

fn unpublish_net_iface_locked(
    published: &mut TcbMap<ArenaString, (u64, ArenaString)>,
    key: &str,
    emit: bool,
) {
    let Some((net_ns, name)) = published.remove(key) else {
        return;
    };
    let name = name.as_str();
    let root = get_root();
    let Some(devices) = root.get_child("devices") else {
        return;
    };
    unlink_bridge_port(&devices, net_ns, name);
    let mut removed_wireless = false;
    for (net_dir, kobj) in find_net_kobjects(&devices, net_ns, name) {
        if kobj.get_symlink("phy80211").is_some() {
            removed_wireless = true;
        }
        if emit {
            kobject_emit_uevent(&kobj, UeventAction::Remove);
        }
        net_dir.remove_child_in(name, net_ns);
    }
    if let Some(class_net) = root
        .get_child("class")
        .and_then(|class| class.get_child("net"))
    {
        class_net.remove_net_symlink(name, net_ns);
    }
    if removed_wireless {
        remove_phy0_if_unused(&root, &devices);
    }
}

fn publish_net_iface_entry(
    root: &Arc<Kobject>,
    class_net: &Arc<Kobject>,
    devices: &Arc<Kobject>,
    virtual_net: &Arc<Kobject>,
    info: &NetIfaceInfo,
    emit: bool,
    moved: bool,
) {
    let net_ns = info.net_ns;
    let name_owned = info.name.clone();
    // If the interface previously lived under a different parent (e.g. under
    // `/devices/virtual/net` before `set_driver_info` attached its PCI parent),
    // retire the stale kobject so udev replaces the old devpath cleanly.
    let canonical_net_dir = match info.pci_parent.as_ref() {
        Some(parent) => pci_net_dir(devices, parent),
        None => Some(virtual_net.clone()),
    };
    for (existing_net_dir, existing_kobj) in find_net_kobjects(devices, net_ns, &name_owned) {
        let same_parent = canonical_net_dir
            .as_ref()
            .is_some_and(|canonical| Arc::ptr_eq(&existing_net_dir, canonical));
        if !same_parent {
            if emit {
                kobject_emit_uevent(&existing_kobj, UeventAction::Remove);
            }
            existing_net_dir.remove_child_in(&name_owned, net_ns);
        }
    }
    let kobj_existed = canonical_net_dir
        .as_ref()
        .is_some_and(|dir| dir.get_child_in(&name_owned, net_ns).is_some());

    // Linux gives every netdev a canonical device kobject and makes the
    // class entry a discovery symlink. Hardware devices live below their
    // real bus parent; only parentless devices such as `lo` live below
    // `/devices/virtual/net`. A class-only DEVPATH cannot be initialized
    // into udev's database and NetworkManager then leaves the link
    // unmanaged with NM_DEVICE_STATE_REASON_NOW_UNMANAGED.
    let (kobj, class_target, subsystem_target) = match info.pci_parent.as_ref() {
        Some(parent) => {
            let host_name = format!("pci{:04x}:{:02x}", parent.segment, parent.bus);
            let slot_name = format!(
                "{:04x}:{:02x}:{:02x}.{}",
                parent.segment, parent.bus, parent.device, parent.function
            );
            let pci_host = get_or_create_child(devices, &host_name);
            let pci_device = get_or_create_child(&pci_host, &slot_name);
            kobject_add_attr(&pci_device, "vendor", {
                let value = parent.vendor_id;
                move || format!("0x{value:04x}\n")
            });
            kobject_add_attr(&pci_device, "device", {
                let value = parent.device_id;
                move || format!("0x{value:04x}\n")
            });
            kobject_add_attr(&pci_device, "subsystem_vendor", {
                let value = parent.subsystem_vendor_id;
                move || format!("0x{value:04x}\n")
            });
            kobject_add_attr(&pci_device, "subsystem_device", {
                let value = parent.subsystem_device_id;
                move || format!("0x{value:04x}\n")
            });
            kobject_add_attr(&pci_device, "class", {
                let value = parent.class;
                move || format!("0x{value:06x}\n")
            });
            add_writable_uevent(
                &pci_device,
                format!(
                    "DRIVER={}\nPCI_CLASS={:06X}\nPCI_ID={:04X}:{:04X}\nPCI_SUBSYS_ID={:04X}:{:04X}\nPCI_SLOT_NAME={}\n",
                    parent.driver,
                    parent.class,
                    parent.vendor_id,
                    parent.device_id,
                    parent.subsystem_vendor_id,
                    parent.subsystem_device_id,
                    slot_name,
                ),
            );
            pci_device.add_symlink("subsystem", "../../../bus/pci");

            let bus = get_or_create_child(root, "bus");
            let pci_bus = get_or_create_child(&bus, "pci");
            let pci_devices = get_or_create_child(&pci_bus, "devices");
            pci_devices.add_symlink(
                slot_name.clone(),
                format!("../../../devices/{host_name}/{slot_name}"),
            );
            if !parent.driver.is_empty() {
                let drivers = get_or_create_child(&pci_bus, "drivers");
                let driver = get_or_create_child(&drivers, &parent.driver);
                driver.add_symlink(
                    slot_name.clone(),
                    format!("../../../../devices/{host_name}/{slot_name}"),
                );
                pci_device.add_symlink(
                    "driver",
                    format!("../../../bus/pci/drivers/{}", parent.driver),
                );
            }

            let net = get_or_create_child(&pci_device, "net");
            let device = get_or_create_net_child(&net, &name_owned, net_ns);
            device.add_symlink("device", "../..");
            (
                device,
                format!("../../devices/{host_name}/{slot_name}/net/{name_owned}"),
                "../../../../../class/net",
            )
        }
        None => (
            get_or_create_net_child(virtual_net, &name_owned, net_ns),
            format!("../../devices/virtual/net/{name_owned}"),
            "../../../../class/net",
        ),
    };
    class_net.add_net_symlink(&name_owned, net_ns, class_target);
    publish_tun_attrs(&kobj, &info.key);
    publish_bonding_attrs(&kobj, &info.key);
    publish_bonding_slave(&kobj, &info.key);
    publish_bridge_port(devices, &kobj, &info.key);
    publish_net_links(devices, &kobj, &info.key);

    if info.is_wireless {
        let class_ieee80211 = {
            let class_dir = get_or_create_child(root, "class");
            get_or_create_child(&class_dir, "ieee80211")
        };
        let phy_existed = class_ieee80211.get_child("phy0").is_some();
        // `ieee80211_class.namespace`: every radio is one of the initial namespace.
        let phy0 = get_or_create_net_child(&class_ieee80211, "phy0", 0);
        kobject_add_attr(&phy0, "index", || "0\n".to_string());
        kobject_add_attr(&phy0, "name", || "phy0\n".to_string());
        let mac = info.mac;
        kobject_add_attr(&phy0, "macaddress", move || {
            format!(
                "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}\n",
                mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
            )
        });
        add_writable_uevent(&phy0, "DEVNAME=phy0\n".to_string());
        phy0.add_symlink("subsystem", "../../../class/ieee80211");
        if let Some(parent) = info.pci_parent.as_ref() {
            let host_name = format!("pci{:04x}:{:02x}", parent.segment, parent.bus);
            let slot_name = format!(
                "{:04x}:{:02x}:{:02x}.{}",
                parent.segment, parent.bus, parent.device, parent.function
            );
            phy0.add_symlink(
                "device",
                format!("../../../devices/{host_name}/{slot_name}"),
            );
        } else {
            phy0.remove_symlink("device");
        }
        let phy_target = if info.pci_parent.is_some() {
            "../../../../../class/ieee80211/phy0"
        } else {
            "../../../../class/ieee80211/phy0"
        };
        kobj.add_symlink("phy80211", phy_target);
        if emit && !phy_existed {
            kobject_emit_uevent(&phy0, UeventAction::Add);
        }
    }
    let ifindex = info.ifindex;
    let loopback = info.loopback;
    // Linux `net/core/net-sysfs.c`. udev keys the device on `ifindex`
    // (its database file is `n<ifindex>`), so it must be the same number
    // rtnetlink reports; `type` is the ARPHRD_* NetworkManager and udev's
    // net_id builtin classify the link by.
    let live = info.key.clone();
    kobject_add_attr(&kobj, "mtu", move || {
        format!("{}\n", net_snapshot(&live).map_or(0, |i| i.mtu))
    });
    kobject_add_attr(&kobj, "ifindex", move || format!("{}\n", ifindex));
    let live = info.key.clone();
    kobject_add_attr(&kobj, "iflink", move || {
        let hook = *NET_IFLINK_HOOK.lock();
        let iflink = hook.and_then(|hook| hook(&live));
        format!("{}\n", iflink.unwrap_or(ifindex))
    });
    let live = info.key.clone();
    kobject_add_attr(&kobj, "type", move || {
        let arphrd = net_snapshot(&live).unwrap_or_default().link.arphrd;
        format!("{}\n", if loopback { 772 } else { arphrd })
    });
    let live = info.key.clone();
    kobject_add_attr(&kobj, "name_assign_type", move || {
        format!(
            "{}\n",
            net_snapshot(&live).map_or(0, |info| info.name_assign_type)
        )
    });
    let live = info.key.clone();
    kobject_add_attr(&kobj, "addr_assign_type", move || {
        format!(
            "{}\n",
            net_snapshot(&live).map_or(0, |info| info.addr_assign_type)
        )
    });
    let live = info.key.clone();
    kobject_add_attr(&kobj, "addr_len", move || {
        let link = net_snapshot(&live).unwrap_or_default().link;
        format!("{}\n", link.addr_len)
    });
    let live = info.key.clone();
    kobject_add_attr(&kobj, "dev_id", move || {
        format!("{:#x}\n", net_snapshot(&live).map_or(0, |info| info.dev_id))
    });
    let live = info.key.clone();
    kobject_add_attr(&kobj, "dev_port", move || {
        format!("{}\n", net_snapshot(&live).map_or(0, |info| info.dev_port))
    });
    let live = info.key.clone();
    kobject_add_attr(&kobj, "link_mode", move || {
        format!("{}\n", net_snapshot(&live).map_or(0, |info| info.link_mode))
    });
    let live = info.key.clone();
    kobject_add_attr(&kobj, "netdev_group", move || {
        format!(
            "{}\n",
            net_snapshot(&live).map_or(0, |info| info.netdev_group)
        )
    });
    let live = info.key.clone();
    kobject_add_attr(&kobj, "address", move || {
        net_snapshot(&live).map_or_else(String::new, |info| format_mac(info.mac, info.link))
    });
    let live = info.key.clone();
    kobject_add_attr(&kobj, "broadcast", move || {
        let link = net_snapshot(&live).unwrap_or_default().link;
        let ethernet = !loopback && link.flags & IFF_BROADCAST != 0;
        format_mac(if ethernet { [0xff; 6] } else { [0; 6] }, link)
    });
    let live = info.key.clone();
    kobject_add_attr(&kobj, "operstate", move || match net_snapshot(&live) {
        Some(i) if i.loopback => "unknown\n".to_string(),
        Some(i) if i.link_up && i.carrier => "up\n".to_string(),
        _ => "down\n".to_string(),
    });
    let live = info.key.clone();
    let key = info.key.clone();
    kobject_add_writable_attr(
        &kobj,
        "carrier",
        move || {
            format!(
                "{}\n",
                u8::from(net_snapshot(&live).is_some_and(|info| info.carrier))
            )
        },
        // `carrier_store`.
        move |buf| {
            let hooks = net_dev_attr_hooks().ok_or(crate::FsError::OperationNotSupported)?;
            (hooks.change_carrier)(&key, kstrtoull10(buf)? != 0)
        },
    );
    let live = info.key.clone();
    kobject_add_attr(&kobj, "speed", move || {
        format!(
            "{}\n",
            net_snapshot(&live)
                .and_then(|info| info.speed_mbps)
                .map_or(-1, |speed| speed as i64)
        )
    });
    let live = info.key.clone();
    kobject_add_attr(&kobj, "duplex", move || {
        match net_snapshot(&live).and_then(|info| info.duplex) {
            Some(NetDuplex::Half) => "half\n",
            Some(NetDuplex::Full) => "full\n",
            None => "unknown\n",
        }
        .to_string()
    });
    let live = info.key.clone();
    kobject_add_attr(&kobj, "dormant", move || {
        format!(
            "{}\n",
            u8::from(net_snapshot(&live).is_some_and(|info| info.dormant))
        )
    });
    let live = info.key.clone();
    kobject_add_attr(&kobj, "testing", move || {
        format!(
            "{}\n",
            u8::from(net_snapshot(&live).is_some_and(|info| info.testing))
        )
    });
    let live = info.key.clone();
    kobject_add_attr(&kobj, "carrier_changes", move || {
        format!(
            "{}\n",
            net_snapshot(&live).map_or(0, |info| info.carrier_changes)
        )
    });
    let live = info.key.clone();
    kobject_add_attr(&kobj, "carrier_up_count", move || {
        format!(
            "{}\n",
            net_snapshot(&live).map_or(0, |info| info.carrier_up_count)
        )
    });
    let live = info.key.clone();
    kobject_add_attr(&kobj, "carrier_down_count", move || {
        format!(
            "{}\n",
            net_snapshot(&live).map_or(0, |info| info.carrier_down_count)
        )
    });
    let live = info.key.clone();
    kobject_add_attr(&kobj, "ifalias", move || {
        net_snapshot(&live).map_or_else(String::new, |info| info.ifalias)
    });
    let live = info.key.clone();
    kobject_add_attr(&kobj, "tx_queue_len", move || {
        format!(
            "{}\n",
            net_snapshot(&live).map_or(0, |info| info.tx_queue_len)
        )
    });
    let live = info.key.clone();
    kobject_add_attr(&kobj, "gro_flush_timeout", move || {
        format!(
            "{}\n",
            net_snapshot(&live).map_or(0, |info| info.gro_flush_timeout_ns)
        )
    });
    let live = info.key.clone();
    kobject_add_attr(&kobj, "napi_defer_hard_irqs", move || {
        format!(
            "{}\n",
            net_snapshot(&live).map_or(0, |info| info.napi_defer_hard_irqs)
        )
    });
    let live = info.key.clone();
    kobject_add_attr(&kobj, "proto_down", move || {
        format!(
            "{}\n",
            u8::from(net_snapshot(&live).is_some_and(|info| info.proto_down))
        )
    });
    let live = info.key.clone();
    kobject_add_attr(&kobj, "threaded", move || {
        format!(
            "{}\n",
            u8::from(net_snapshot(&live).is_some_and(|info| info.threaded))
        )
    });
    let live = info.key.clone();
    kobject_add_attr(&kobj, "flags", move || {
        // `dev->flags`: those of its kind of link (+ IFF_UP once up), or
        // IFF_UP | IFF_LOOPBACK for `lo`. The volatile
        // IFF_RUNNING / IFF_LOWER_UP are never stored there — only
        // `dev_get_flags` (rtnetlink, SIOCGIFFLAGS) adds them.
        let snap = net_snapshot(&live);
        let up = snap.as_ref().is_some_and(|i| i.link_up);
        let mut flags: u32 = if loopback {
            0x1 | 0x8
        } else {
            let kind = snap.as_ref().map(|i| i.link).unwrap_or_default();
            kind.flags | if up { 0x1 } else { 0 }
        };
        // `__dev_set_promiscuity` / `__dev_set_allmulti` keep IFF_PROMISC
        // (0x100) / IFF_ALLMULTI (0x200) in `dev->flags` while their
        // reference counts (packet-socket memberships) are non-zero.
        if snap.as_ref().is_some_and(|i| i.promisc) {
            flags |= 0x100;
        }
        if snap.as_ref().is_some_and(|i| i.allmulti) {
            flags |= 0x200;
        }
        flags |= bonding_attr_hooks().map_or(0, |hooks| (hooks.flags)(&live));
        format!("{:#x}\n", flags)
    });
    // A net interface is not a char/block device (no MAJOR/MINOR), but
    // udev still needs a walkable `uevent` file + a `subsystem` symlink so
    // the coldplug walker derives SUBSYSTEM=net and `udevadm info` accepts
    // the syspath. Linux ref: `net/core/net-sysfs.c` (netdev_register_kobject)
    // exposes INTERFACE + IFINDEX in the netdev uevent.
    let mut uevent_str = format!("INTERFACE={}\nIFINDEX={}\n", name_owned, ifindex);
    if info.is_wireless {
        uevent_str.push_str("DEVTYPE=wlan\n");
    }
    add_writable_uevent(&kobj, uevent_str);
    kobj.add_symlink("subsystem", subsystem_target);

    // Linux's `netstat_group` is present on every netdev. Read the same
    // live counters that back /proc/net/dev and rtnetlink, so the three
    // compatibility surfaces never drift or manufacture placeholder data.
    add_net_rx_queues(&kobj, &info.key, moved);
    add_net_tx_queues(&kobj, &info.key);

    let statistics = get_or_create_child(&kobj, "statistics");
    for name in [
        "rx_packets",
        "tx_packets",
        "rx_bytes",
        "tx_bytes",
        "rx_errors",
        "tx_errors",
        "rx_dropped",
        "tx_dropped",
        "multicast",
        "collisions",
        "rx_length_errors",
        "rx_over_errors",
        "rx_crc_errors",
        "rx_frame_errors",
        "rx_fifo_errors",
        "rx_missed_errors",
        "tx_aborted_errors",
        "tx_carrier_errors",
        "tx_fifo_errors",
        "tx_heartbeat_errors",
        "tx_window_errors",
        "rx_compressed",
        "tx_compressed",
        "rx_nohandler",
    ] {
        let live = info.key.clone();
        kobject_add_attr(&statistics, name, move || {
            format!(
                "{}\n",
                net_snapshot(&live).map_or(0, |info| net_stat_value(&info.stats, name))
            )
        });
    }

    if emit {
        kobject_emit_uevent(
            &kobj,
            if kobj_existed {
                UeventAction::Change
            } else {
                UeventAction::Add
            },
        );
    }
}

/// Queue an ADD uevent for every canonical network-device node.
///
/// Boot calls this after [`populate_net_class`] and after marking the bounded
/// udev replay window. systemd-udevd therefore sees each interface even
/// though it starts after NARF's drivers have registered, initializes its
/// device database, and lets NetworkManager take ownership of the link.
pub fn emit_net_device_add_events() -> usize {
    let root = get_root();
    let Some(devices) = root.get_child("devices") else {
        return 0;
    };
    let mut count = 0;
    for info in net_snapshots() {
        let kobj = match info.pci_parent.as_ref() {
            Some(parent) => pci_net_dir(&devices, parent),
            None => devices
                .get_child("virtual")
                .and_then(|virtual_devices| virtual_devices.get_child("net")),
        }
        .and_then(|net| net.get_child_in(&info.name, info.net_ns));
        if let Some(kobj) = kobj {
            kobject_emit_uevent(&kobj, UeventAction::Add);
            count += 1;
        }
    }
    count
}

/// Populate `/sys/class/input/event<N>/` for every registered evdev device.
/// Linux ref: `evdev_connect` (drivers/input/evdev.c:1306).
///
/// libudev/libinput enumerate input via `/sys/class/input/`: for each node
/// they read `dev` (`<major>:<minor>`) and `uevent` (MAJOR/MINOR/DEVNAME),
/// then open `/dev/input/event<N>` and tag it via EVIOCGBIT. We expose one
/// kobject per device the `narf-input` router actually has (event0 = the
/// virtio keyboard, event1 = the virtio tablet, …), keyed off
/// `ROUTER.device_ids()` so sysfs matches the real `/dev/input/` nodes.
/// Major 13 / minor 64+N is the Linux evdev `dev_t` convention.
/// Format an evdev capability bitmap as Linux's uevent/`input_print_bitmap`
/// string: space-separated `unsigned long` hex words, most-significant word
/// first, word 0 always printed. libudev's `make_bit` parses it from the end.
fn fmt_cap_bitmap(words: &[u64]) -> alloc::string::String {
    let hi = words.iter().rposition(|&w| w != 0).unwrap_or(0);
    let mut s = alloc::string::String::new();
    for i in (0..=hi).rev() {
        if i != hi {
            s.push(' ');
        }
        s.push_str(&format!("{:x}", words[i]));
    }
    s
}

/// udev's `input_id`: a sensor by its property, or by three axes and no key.
fn is_accelerometer(caps: &narf_input::evdev::DeviceCaps) -> bool {
    use narf_input::{abs, evdev::prop};
    let has_keys = caps.evbit & (1 << (narf_input::evdev::EventType::Key as u16)) != 0;
    let axes = [abs::ABS_X, abs::ABS_Y, abs::ABS_Z];
    caps.has_prop(prop::ACCELEROMETER)
        || (!has_keys && axes.iter().all(|axis| caps.absbit.get(*axis)))
}

/// udev's `input_id` on a device without mouse buttons: joystick or gamepad
/// buttons and axes beyond X, Y and Z make a joystick (pedals have no
/// button), unless there is but one of them, the device is a sensor, a
/// tablet or a touch device, or it is a keyboard that declares every key
/// there is.
pub(crate) fn is_joystick(caps: &narf_input::evdev::DeviceCaps) -> bool {
    use narf_input::{abs, btn, evdev::prop};
    /// LEFTCTRL, CAPSLOCK, NUMLOCK, INSERT, MUTE, CALC, FILE, MAIL,
    /// PLAYPAUSE and BRIGHTNESSDOWN.
    const WELL_KNOWN_KEYBOARD_KEYS: [u16; 10] = [29, 58, 69, 110, 113, 140, 144, 155, 164, 224];
    let keyboard_keys = WELL_KNOWN_KEYBOARD_KEYS
        .iter()
        .filter(|key| caps.keybit.get(**key))
        .count();
    // Joystick and gamepad buttons, BTN_DPAD_* and BTN_TRIGGER_HAPPY1 to 40.
    let buttons = (btn::BTN_TRIGGER..btn::BTN_TOOL_PEN)
        .chain(0x220..=0x223)
        .chain(0x2c0..=0x2e7)
        .filter(|button| caps.keybit.get(*button))
        .count();
    // ABS_RX to ABS_PRESSURE, that is beyond X, Y and Z.
    let axes = (3..0x18).filter(|axis| caps.absbit.get(*axis)).count();
    let pointer = caps.absbit.get(abs::ABS_X)
        && caps.absbit.get(abs::ABS_Y)
        && (caps.has_prop(prop::DIRECT)
            || [
                btn::BTN_STYLUS,
                btn::BTN_TOOL_PEN,
                btn::BTN_TOOL_FINGER,
                btn::BTN_TOUCH,
            ]
            .iter()
            .any(|tool| caps.keybit.get(*tool)));
    !is_accelerometer(caps) && !pointer && keyboard_keys < 4 && buttons + axes >= 2
}

/// Build the `EV=`/`KEY=`/`REL=`/`ABS=` uevent lines a device's capability
/// set contributes. udev (libudev/libudev-zero, replacing the kernel's
/// `60-input-id` builtin) reads these to set `ID_INPUT*` — without them
/// libinput skips the device entirely. Linux ref: `input_add_uevent_bm_var`
/// (drivers/input/input.c).
pub(crate) fn evdev_caps_uevent(caps: &narf_input::evdev::DeviceCaps) -> alloc::string::String {
    use narf_input::evdev::EventType;
    let mut s = format!("EV={:x}\n", caps.evbit);
    let has_key = caps.evbit & (1 << (EventType::Key as u16)) != 0;
    let has_rel = caps.evbit & (1 << (EventType::Rel as u16)) != 0;
    let has_abs = caps.evbit & (1 << (EventType::Abs as u16)) != 0;
    if has_key {
        s.push_str(&format!("KEY={}\n", fmt_cap_bitmap(&caps.keybit.words)));
    }
    if has_rel {
        s.push_str(&format!("REL={}\n", fmt_cap_bitmap(&caps.relbit.words)));
    }
    if has_abs {
        s.push_str(&format!("ABS={}\n", fmt_cap_bitmap(&caps.absbit.words)));
    }
    if caps.evbit & (1 << (EventType::Ff as u16)) != 0 {
        s.push_str(&format!("FF={}\n", fmt_cap_bitmap(&caps.ffbit.words)));
    }
    // ID_INPUT* properties. On real Linux these are added by udev's
    // `input_id` builtin (reading the same capability bitmaps) and are
    // what libinput keys on to accept + classify a device. NARF has no
    // udevd, so emit them directly in the synthesised uevent — udev reads
    // uevent-file properties without a database, so libinput's
    // `evdev_configure_device` sees the device type and stops reporting
    // "no input devices". Classification mirrors input_id's coarse rules:
    // a relative pointer is a mouse, an absolute device a touchscreen,
    // otherwise a key-only device is a keyboard.
    // PROP= — the INPUT_PROP_* bitmap, same shape as the other
    // capability lines (Linux `input_add_uevent_bm_var`).
    s.push_str(&format!("PROP={}\n", fmt_cap_bitmap(&caps.propbit.words)));
    s.push_str("ID_INPUT=1\n");
    // Property-driven classification first: the props are the
    // authoritative statement of what the device IS. A BUTTONPAD
    // device is a touchpad even though it also carries BTN_LEFT +
    // ABS axes (the heuristic below would call it a mouse or a
    // touchscreen); a DIRECT device with a tool key is a tablet, and
    // with BTN_TOUCH a touchscreen.
    if is_accelerometer(caps) {
        s.push_str("ID_INPUT_ACCELEROMETER=1\n");
        return s;
    }
    {
        use narf_input::evdev::{key, prop};
        if caps.has_prop(prop::BUTTONPAD) {
            s.push_str("ID_INPUT_TOUCHPAD=1\n");
            return s;
        }
        // udev's `input_id`: with X and Y, a pen or a stylus button makes a
        // tablet and a finger off the screen a touchpad.
        let has_position =
            caps.absbit.get(narf_input::abs::ABS_X) && caps.absbit.get(narf_input::abs::ABS_Y);
        let is_direct = caps.has_prop(prop::DIRECT);
        let has_pen = caps.keybit.get(key::BTN_TOOL_PEN) || caps.keybit.get(key::BTN_STYLUS);
        if has_pen && (has_position || is_direct) {
            s.push_str("ID_INPUT_TABLET=1\n");
            return s;
        }
        if has_position && caps.keybit.get(key::BTN_TOOL_FINGER) && !is_direct {
            s.push_str("ID_INPUT_TOUCHPAD=1\n");
            return s;
        }
        if caps.has_prop(prop::DIRECT) && caps.keybit.get(key::BTN_TOUCH) {
            s.push_str("ID_INPUT_TOUCHSCREEN=1\n");
            return s;
        }
    }
    // BTN_LEFT (0x110) present ⇒ the device carries mouse buttons.
    let has_mouse_btn = caps.keybit.get(0x110);
    if has_rel {
        s.push_str("ID_INPUT_MOUSE=1\n");
    } else if has_abs && has_mouse_btn {
        // Absolute axes + mouse buttons + no direct-touch property = an
        // absolute pointer (QEMU virtio-tablet). udev's input_id tags this
        // ID_INPUT_MOUSE, and libinput turns it into a wl_pointer that reports
        // POINTER_MOTION_ABSOLUTE — so the pointer sits at the true host
        // position. Tagging it TOUCHSCREEN instead would route it through
        // touch handling and starve apps of pointer/click events.
        s.push_str("ID_INPUT_MOUSE=1\n");
    } else if is_joystick(caps) {
        s.push_str("ID_INPUT_JOYSTICK=1\n");
    } else if has_abs {
        s.push_str("ID_INPUT_TOUCHSCREEN=1\n");
    } else if has_key {
        s.push_str("ID_INPUT_KEYBOARD=1\n");
    }
    s
}

// Serialize the initial snapshot with late registration/removal, including
// notification order. The router never holds its device lock in this callback.
static INPUT_PUBLICATION: IrqSafeSpinLock<()> = IrqSafeSpinLock::new(());

pub fn populate_input_class() {
    class_register("input");
    publish_mice();
    narf_input::evdev::ROUTER.set_device_change_hook(input_device_changed);
    for id in narf_input::evdev::ROUTER.device_ids() {
        publish_input_device(id, false);
    }
}

fn input_device_changed(
    _router: &narf_input::evdev::Router,
    id: narf_input::evdev::DeviceId,
    change: narf_input::evdev::DeviceChange,
) {
    match change {
        narf_input::evdev::DeviceChange::Added => publish_input_device(id, true),
        narf_input::evdev::DeviceChange::Removed => unpublish_input_device(id),
    }
}

/// A `/dev/input` node beside `eventN` as a device of its own under
/// `parent`, `devpath` being where that is below `/sys/devices`.
fn publish_legacy_input_node(
    parent: &Arc<Kobject>,
    devpath: &str,
    node: crate::devfs_input::legacy::LegacyNode,
) -> Arc<Kobject> {
    let (name, minor) = (node.name(), node.minor());
    let kobj = Kobject::new_child(parent.clone(), name.clone());
    kobject_add_attr(&kobj, "dev", move || format!("13:{minor}\n"));
    let uevent = format!("MAJOR=13\nMINOR={minor}\nDEVNAME=input/{name}\n");
    let weak = alloc::sync::Arc::downgrade(&kobj);
    kobject_add_writable_attr(
        &kobj,
        "uevent",
        move || uevent.clone(),
        move |data: &[u8]| {
            if let Some(k) = weak.upgrade() {
                kobject_emit_uevent_from_write(&k, data);
            }
            Ok(())
        },
    );
    // From /sys/devices/<devpath>/<name>.
    let up = "../".repeat(devpath.split('/').count() + 2);
    kobj.add_symlink("subsystem", format!("{up}class/input"));
    class_register("input").add_symlink(name.clone(), format!("../../devices/{devpath}/{name}"));
    let dev_dir = get_or_create_child(&get_root(), "dev");
    get_or_create_child(&dev_dir, "char").add_symlink(
        format!("13:{minor}"),
        format!("../../devices/{devpath}/{name}"),
    );
    kobj
}

/// `/sys/devices/virtual/input/mice`, which is there without any device.
fn publish_mice() {
    let devices = get_or_create_child(&get_root(), "devices");
    let virtual_devices = get_or_create_child(&devices, "virtual");
    let input = get_or_create_child(&virtual_devices, "input");
    let mice = crate::devfs_input::legacy::LegacyNode::Mice;
    if input.get_child(&mice.name()).is_none() {
        publish_legacy_input_node(&input, "virtual/input", mice);
    }
}

fn publish_input_device(id: narf_input::evdev::DeviceId, emit: bool) {
    let _settle = SettleRemovals::after_unlock();
    let _publication = INPUT_PUBLICATION.lock();
    let Some(device) = narf_input::evdev::ROUTER.node(id) else {
        return;
    };
    let class_input = class_register("input");
    let root = get_root();
    // Mirror Linux's /sys/devices/.../inputN/eventN topology. This is
    // load-bearing for logind: elogind's `session_device_verify` (TakeDevice)
    // classifies an evdev node then requires a *parent* device whose subsystem
    // is "input" via `sd_device_get_parent_with_subsystem_devtype(dev,"input")`
    // — DRM nodes skip this, evdev nodes do not. A flat /sys/class/input/eventN
    // has no such parent, so TakeDevice returns -ENODEV and libinput never
    // opens the device (kwin: "Failed to open /dev/input/eventN (No such
    // device)"). Rooting eventN under an `inputN` parent (subsystem=input)
    // gives the walk a device to find. The seat tag then attaches to the
    // parent `inputN` (via /run/udev/data/+input:inputN); Linux ref:
    // drivers/input/input.c `input_register_device` (creates input%d) +
    // evdev.c (creates event%d as its child).
    let devices = get_or_create_child(&root, "devices");
    let platform = get_or_create_child(&devices, "platform");
    let narf_input = get_or_create_child(&platform, "narf-input");

    // The platform PARENT needs a subsystem of its own, and a bus directory to
    // point at. udev's `path_id` builtin composes ID_PATH by walking a device's
    // parents and classifying each by its subsystem:
    //
    //     } else if (streq(subsys, "platform")) {
    //             path_prepend(&path, "platform-%s", sysname);
    //             supported_transport = true;
    //             supported_parent = true;
    //
    // (systemd src/udev/udev-builtin-path_id.c). With no `subsystem` link here,
    // sd_device_get_subsystem() on this parent returns -ENOENT, path_id
    // composes nothing and fails outright — measured in-guest as
    //
    //     Builtin command 'path_id' fails: No such file or directory
    //     71-seat.rules:75 IMPORT{builtin}="path_id": Failed to run builtin
    //
    // and 71-seat.rules is exactly the file that assigns the `seat` TAG that
    // libinput enumerates by. Linux gives every platform device
    // `subsystem -> ../../../bus/platform` plus a back-link under
    // /sys/bus/platform/devices (drivers/base/bus.c `bus_add_device`).
    {
        let bus = get_or_create_child(&root, "bus");
        let bus_platform = get_or_create_child(&bus, "platform");
        let bus_platform_devices = get_or_create_child(&bus_platform, "devices");
        // /sys/devices/platform/narf-input -> three levels up is /sys.
        narf_input.add_symlink("subsystem", "../../../bus/platform");
        // /sys/bus/platform/devices/narf-input -> four levels up is /sys.
        bus_platform_devices.add_symlink("narf-input", "../../../../devices/platform/narf-input");
        // Linux gives EVERY kobject a uevent attr (drivers/base/core.c
        // `uevent_store`); `udevadm trigger` writes "add" to each one it walks.
        let weak = alloc::sync::Arc::downgrade(&narf_input);
        kobject_add_writable_attr(
            &narf_input,
            "uevent",
            || String::from("DRIVER=narf-input\n"),
            move |data: &[u8]| {
                if let Some(k) = weak.upgrade() {
                    kobject_emit_uevent_from_write(&k, data);
                }
                Ok(())
            },
        );
    }

    let dev_dir = get_or_create_child(&root, "dev");
    let dev_char = get_or_create_child(&dev_dir, "char");
    // udev scandir()s both /sys/dev/{char,block}; keep block present too.
    let _dev_block = get_or_create_child(&dev_dir, "block");

    let n = id.0.saturating_sub(1);
    let minor = 64 + n;
    // Refreshing sysfs must preserve existing kobject identity. A device
    // arriving concurrently with the initial snapshot is published once.
    if narf_input.get_child(&format!("input{}", n)).is_some() {
        return;
    }

    // The device's registered identity (name/phys/id) — sysfs and
    // the parent uevent report the transport's real values, not a
    // per-index synthetic name.
    let caps = narf_input::evdev::ROUTER.caps(id);
    let dev_name = caps
        .as_ref()
        .map(|c| c.name.clone())
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| format!("narf-input{}", n));
    let dev_phys = caps.as_ref().map(|c| c.phys.clone()).unwrap_or_default();
    let dev_uniq = caps.as_ref().map(|c| c.uniq.clone()).unwrap_or_default();
    // The three as the variables of the two `uevent` files.
    let [event_name, event_phys, event_uniq] =
        [&dev_name, &dev_phys, &dev_uniq].map(|text| crate::uevent::uevent_value(text));
    let dev_id = caps
        .as_ref()
        .map(|c| c.id)
        .unwrap_or(narf_input::evdev::InputId::new(
            narf_input::evdev::bus::VIRTUAL,
            0,
            0,
            0,
        ));

    // ── Parent input device: /sys/devices/platform/narf-input/inputN ──
    let inputn = Kobject::new_child(narf_input.clone(), format!("input{}", n));
    {
        let attr_name = dev_name.clone();
        kobject_add_attr(&inputn, "name", move || format!("{}\n", attr_name));
    }
    {
        let attr_phys = dev_phys.clone();
        kobject_add_attr(&inputn, "phys", move || format!("{}\n", attr_phys));
    }
    {
        let attr_uniq = dev_uniq.clone();
        kobject_add_attr(&inputn, "uniq", move || format!("{}\n", attr_uniq));
    }
    // ── `id/` subdirectory: …/inputN/id/{bustype,vendor,product,version}
    // A real child kobject, not slash-named attrs (the VFS cannot walk
    // those). Linux ref: drivers/input/input.c `input_dev_id_attr_group`
    // (.name = "id", attrs bustype/vendor/product/version); each show
    // emits "%04x\n" (`INPUT_DEV_ID_ATTR`). The values come from the
    // same `dev_id` the uevent PRODUCT= line below is built from, so
    // the sysfs files and the uevent line can never disagree. The
    // uevent line itself stays "%x/%x/%x/%x" per `input_dev_uevent`.
    let id_dir = Kobject::new_child(inputn.clone(), "id");
    {
        let bustype = dev_id.bustype;
        kobject_add_attr(&id_dir, "bustype", move || format!("{:04x}\n", bustype));
    }
    {
        let vendor = dev_id.vendor;
        kobject_add_attr(&id_dir, "vendor", move || format!("{:04x}\n", vendor));
    }
    {
        let product = dev_id.product;
        kobject_add_attr(&id_dir, "product", move || format!("{:04x}\n", product));
    }
    {
        let version = dev_id.version;
        kobject_add_attr(&id_dir, "version", move || format!("{:04x}\n", version));
    }
    // A `uevent` file is what sd_device_new_from_syspath uses to accept a
    // directory as a device (so the parent walk resolves it). Writable, like
    // the child eventN below: `udevadm trigger --action=add` walks /sys and
    // writes "add" to every device's uevent file — including this parent
    // input *device* node. Without a store, that write hits ReadOnly and no
    // parent-device ADD is ever broadcast, so real udevd never runs its
    // input rules against inputN and never writes /run/udev/data/+input:inputN
    // (the seat-tag DB file libinput needs — see the topology comment above).
    // In Linux EVERY kobject's uevent attr is writable (`uevent_store`,
    // drivers/base/core.c:2453); mirror that. Weak ref avoids a closure↔kobject
    // refcount cycle.
    {
        let pu = format!(
            "PRODUCT={:x}/{:x}/{:x}/{:x}\nNAME=\"{}\"\nPHYS=\"{}\"\nUNIQ=\"{}\"\n",
            dev_id.bustype,
            dev_id.vendor,
            dev_id.product,
            dev_id.version,
            event_name,
            event_phys,
            event_uniq
        );
        let weak = alloc::sync::Arc::downgrade(&inputn);
        kobject_add_writable_attr(
            &inputn,
            "uevent",
            move || pu.clone(),
            move |data: &[u8]| {
                if let Some(k) = weak.upgrade() {
                    kobject_emit_uevent_from_write(&k, data);
                }
                Ok(())
            },
        );
    }
    // subsystem → /sys/class/input (basename "input"). From
    // /sys/devices/platform/narf-input/inputN that is four levels up.
    inputn.add_symlink("subsystem", "../../../../class/input");

    // ── evdev char node: …/inputN/eventN ──
    let eventn = Kobject::new_child(inputn.clone(), format!("event{}", n));
    {
        let dev = format!("13:{}\n", minor);
        kobject_add_attr(&eventn, "dev", move || dev.clone());
    }
    // Capability bitmaps (EV/KEY/REL/ABS) so udev tags ID_INPUT* and
    // libinput classifies + opens the device. Sourced from the live
    // router so they match what EVIOCGBIT reports on /dev/input/eventN.
    let caps_lines = narf_input::evdev::ROUTER
        .caps(id)
        .map(|c| evdev_caps_uevent(&c))
        .unwrap_or_default();
    let uevent = format!(
        "MAJOR=13\nMINOR={}\nDEVNAME=input/event{}\nPRODUCT={:x}/{:x}/{:x}/{:x}\nNAME=\"{}\"\nPHYS=\"{}\"\nUNIQ=\"{}\"\n{}",
        minor,
        n,
        dev_id.bustype,
        dev_id.vendor,
        dev_id.product,
        dev_id.version,
        event_name,
        event_phys,
        event_uniq,
        caps_lines
    );
    // Writable so `udevadm trigger` (which writes "add"/"change" to the
    // uevent file) makes the kernel broadcast a netlink uevent. Weak ref
    // so the attr closure doesn't pin the kobject in a cycle. Linux ref:
    // `uevent_store` (drivers/base/core.c:2453).
    let weak = alloc::sync::Arc::downgrade(&eventn);
    kobject_add_writable_attr(
        &eventn,
        "uevent",
        move || uevent.clone(),
        move |data: &[u8]| {
            if let Some(k) = weak.upgrade() {
                kobject_emit_uevent_from_write(&k, data);
            }
            Ok(())
        },
    );
    // subsystem → /sys/class/input (five levels up from the event node).
    eventn.add_symlink("subsystem", "../../../../../class/input");

    // ── /sys/class/input/{inputN,eventN} → the /sys/devices nodes ──
    // Linux makes the class entries symlinks into /sys/devices.
    class_input.add_symlink(
        format!("input{}", n),
        format!("../../devices/platform/narf-input/input{}", n),
    );
    class_input.add_symlink(
        format!("event{}", n),
        format!("../../devices/platform/narf-input/input{}/event{}", n, n),
    );

    // ── /sys/dev/char/13:<minor> → the evdev node under /sys/devices ──
    // sd_device_new_from_devnum('c',13:<minor>) realpath()s this link;
    // landing under /sys/devices/.../inputN/eventN gives it a walkable
    // "input" parent (unlike the old /sys/class/input/eventN target).
    dev_char.add_symlink(
        format!("13:{}", minor),
        format!("../../devices/platform/narf-input/input{}/event{}", n, n),
    );

    // ── …/inputN/{mouseN,jsN}, for a device that has them ──
    let devpath = format!("platform/narf-input/input{n}");
    let legacy: Vec<_> = crate::devfs_input::legacy::LegacyNode::of(&device)
        .map(|node| {
            let kobj = publish_legacy_input_node(&inputn, &devpath, node);
            // `device_add_class_symlinks`.
            kobj.add_symlink("device", format!("../../input{n}"));
            kobj
        })
        .collect();
    if emit {
        kobject_emit_uevent(&inputn, UeventAction::Add);
        kobject_emit_uevent(&eventn, UeventAction::Add);
        for node in &legacy {
            kobject_emit_uevent(node, UeventAction::Add);
        }
    }
}

fn unpublish_input_device(id: narf_input::evdev::DeviceId) {
    let _settle = SettleRemovals::after_unlock();
    let _publication = INPUT_PUBLICATION.lock();
    let root = get_root();
    let Some(parent) = root
        .get_child("devices")
        .and_then(|devices| devices.get_child("platform"))
        .and_then(|platform| platform.get_child("narf-input"))
    else {
        return;
    };
    let n = id.0.saturating_sub(1);
    let Some(inputn) = parent.get_child(&format!("input{}", n)) else {
        return;
    };
    let class = root
        .get_child("class")
        .and_then(|class| class.get_child("input"));
    let chars = root.get_child("dev").and_then(|dev| dev.get_child("char"));
    // The names are still the device's: they are freed after this.
    for name in inputn.child_names() {
        let Some(node) = crate::devfs_input::legacy::LegacyNode::parse(&name) else {
            continue;
        };
        if let Some(kobj) = inputn.get_child(&name) {
            kobject_emit_uevent(&kobj, UeventAction::Remove);
        }
        inputn.remove_child(&name);
        if let Some(class) = &class {
            class.remove_symlink(&name);
        }
        if let Some(chars) = &chars {
            chars.remove_symlink(&format!("13:{}", node.minor()));
        }
    }
    if let Some(eventn) = inputn.get_child(&format!("event{}", n)) {
        kobject_emit_uevent(&eventn, UeventAction::Remove);
    }
    kobject_emit_uevent(&inputn, UeventAction::Remove);
    // Children retain their parent. Break the reverse edge so detached
    // devices are reclaimed after their last open sysfs reference closes.
    inputn.remove_child(&format!("event{}", n));
    if let Some(class) = &class {
        class.remove_symlink(&format!("event{}", n));
        class.remove_symlink(&format!("input{}", n));
    }
    if let Some(chars) = &chars {
        chars.remove_symlink(&format!("13:{}", 64 + n));
    }
    parent.remove_child(&format!("input{}", n));
}

/// Populate `/sys/kernel/` with standard kernel-global files.
///
/// Entries:
/// - `uevent_seqnum`              — current netlink uevent sequence number.
/// - `sections/{.text,.data,.bss}` — kernel image section starts at
///   0400 (Linux `kernel/ksysfs.c` `__ATTR_RO_MODE(..., 0400)`): the
///   addresses defeat KASLR, so only root may open them, unlike the
///   0444 default every other attr here gets.
/// - `mm/transparent_hugepage/enabled` — THP policy string; NARF has no THP,
///   so the active value is always `[never]`. redis probes this at startup to
///   issue its THP warning; jemalloc reads it to tune huge-page hinting.
///   Linux ref: `mm/huge_memory.c` `enabled_show` (6.9).
/// - `mm/transparent_hugepage/defrag` — THP defrag policy; also `[never]` here.
///   Linux ref: `mm/huge_memory.c` `defrag_show` (6.9).
///
/// Linux ref: `kernel_kobj` (lib/kobject.c:817).
pub fn populate_kernel_dir() {
    let root = get_root();
    let kernel = get_or_create_child(&root, "kernel");
    kobject_add_attr(&kernel, "uevent_seqnum", crate::uevent::gen_uevent_seqnum);
    let sections = get_or_create_child(&kernel, "sections");
    for (name, addr) in narf_observability::kallsyms::section_addresses() {
        kobject_add_attr_mode(&sections, name, 0o400, move || format!("0x{:016x}\n", addr));
    }
    kobject_add_bin_attr(&kernel, "notes", Arc::new(kernel_notes_read));
    ksysfs::populate(&kernel);

    // sysfs_create_mount_point(kernel_kobj, "tracing"), for crate::tracefs.
    let _ = get_or_create_child(&kernel, "tracing");

    let mm = get_or_create_child(&kernel, "mm");
    populate_thp_dir(&mm);
    hugetlb::populate(&mm);
    ksm::populate(&mm);
    domain_slab::populate(&mm);
}

// ── /sys/kernel/mm/transparent_hugepage ─────────────────────────────
//
// `mm/huge_memory.c::hugepage_attr` and `mm/khugepaged.c::khugepaged_attr`.
// These are root-writable (0644) policy knobs; distributions set them at
// boot through tmpfiles.d (CachyOS: `w! .../defrag - - - - defer+madvise`,
// `w! .../khugepaged/max_ptes_none - - - - 409`). They were read-only here,
// so every such write failed with EROFS and systemd-tmpfiles reported the
// boot as failed.
//
// LINUX-GAP: NARF has no transparent huge pages and no khugepaged. The
// knobs store, validate and report exactly as Linux's do, and the policy
// they select has nothing to act on. `enabled` defaults to `never`, which
// is what a `CONFIG_TRANSPARENT_HUGEPAGE_NEVER` kernel boots with and the
// only honest answer here (`defrag` likewise defaults to `never`); the
// rest carry Linux's defaults. A number too
// large for its type is -EINVAL here where `kstrto*` answers -ERANGE
// (`FsError` has no ERANGE).

/// `TRANSPARENT_HUGEPAGE_*` policy for `enabled`: 0 never, 1 madvise, 2 always.
static THP_ENABLED: AtomicU32 = AtomicU32::new(0);
/// `defrag`: 0 never, 1 madvise, 2 defer+madvise, 3 defer, 4 always.
/// Linux boots with `madvise` (`TRANSPARENT_HUGEPAGE_DEFRAG_REQ_MADV_FLAG`); NARF
/// keeps `never`, the policy it actually has with no THP to defragment for.
static THP_DEFRAG: AtomicU32 = AtomicU32::new(0);
/// `TRANSPARENT_HUGEPAGE_USE_ZERO_PAGE_FLAG` — set by default.
static THP_USE_ZERO_PAGE: AtomicU32 = AtomicU32::new(1);
/// `split_underused_thp` — `true` by default.
static THP_SHRINK_UNDERUSED: AtomicU32 = AtomicU32::new(1);
/// `TRANSPARENT_HUGEPAGE_DEFRAG_KHUGEPAGED_FLAG` — set by default.
static KHP_DEFRAG: AtomicU32 = AtomicU32::new(1);
/// `khugepaged_init`: `HPAGE_PMD_NR - 1`, `/ 8`, `/ 2`, `* 8`.
static KHP_MAX_PTES_NONE: AtomicU32 = AtomicU32::new(HPAGE_PMD_NR - 1);
static KHP_MAX_PTES_SWAP: AtomicU32 = AtomicU32::new(HPAGE_PMD_NR / 8);
static KHP_MAX_PTES_SHARED: AtomicU32 = AtomicU32::new(HPAGE_PMD_NR / 2);
static KHP_PAGES_TO_SCAN: AtomicU32 = AtomicU32::new(HPAGE_PMD_NR * 8);
static KHP_SCAN_SLEEP_MS: AtomicU32 = AtomicU32::new(10000);
static KHP_ALLOC_SLEEP_MS: AtomicU32 = AtomicU32::new(60000);

/// `HPAGE_PMD_NR` on x86_64/arm64 with 4 KiB pages.
const HPAGE_PMD_NR: u32 = 512;
/// `HPAGE_PMD_SIZE`.
const HPAGE_PMD_SIZE: u64 = 2 * 1024 * 1024;

/// `lib/string.c::sysfs_streq`: equal, allowing one trailing newline.
fn sysfs_streq(buf: &[u8], s: &str) -> bool {
    buf.strip_suffix(b"\n").unwrap_or(buf) == s.as_bytes()
}

/// `lib/kstrtox.c::kstrtoull(s, 10, ..)`: optional `+`, at least one
/// digit, optional single trailing newline, nothing else.
fn kstrtoull10(buf: &[u8]) -> Result<u64, crate::FsError> {
    let s = buf.strip_prefix(b"+").unwrap_or(buf);
    let s = s.strip_suffix(b"\n").unwrap_or(s);
    if s.is_empty() || !s.iter().all(u8::is_ascii_digit) {
        return Err(crate::FsError::InvalidData);
    }
    let mut v: u64 = 0;
    for &d in s {
        v = v
            .checked_mul(10)
            .and_then(|v| v.checked_add(u64::from(d - b'0')))
            .ok_or(crate::FsError::InvalidData)?;
    }
    Ok(v)
}

/// `kstrtouint(s, 10, ..)`.
fn kstrtouint10(buf: &[u8]) -> Result<u32, crate::FsError> {
    u32::try_from(kstrtoull10(buf)?).map_err(|_| crate::FsError::InvalidData)
}

/// `lib/kstrtox.c::kstrtobool` — the first character (two for `on`/`of`).
fn kstrtobool(buf: &[u8]) -> Result<bool, crate::FsError> {
    match buf.first() {
        Some(b'e' | b'E' | b'y' | b'Y' | b't' | b'T' | b'1') => Ok(true),
        Some(b'd' | b'D' | b'n' | b'N' | b'f' | b'F' | b'0') => Ok(false),
        Some(b'o' | b'O') => match buf.get(1) {
            Some(b'n' | b'N') => Ok(true),
            Some(b'f' | b'F') => Ok(false),
            _ => Err(crate::FsError::InvalidData),
        },
        _ => Err(crate::FsError::InvalidData),
    }
}

/// Render an enum knob Linux-style: every choice, the active one bracketed.
fn thp_choices(choices: &[&str], active: u32) -> String {
    let mut out = String::new();
    for (i, c) in choices.iter().enumerate() {
        if i > 0 {
            out.push(' ');
        }
        if i as u32 == active {
            out.push('[');
            out.push_str(c);
            out.push(']');
        } else {
            out.push_str(c);
        }
    }
    out.push('\n');
    out
}

/// `enabled_show` order: always madvise never.
const THP_ENABLED_CHOICES: [&str; 3] = ["always", "madvise", "never"];
/// `defrag_show` order: always defer defer+madvise madvise never.
const THP_DEFRAG_CHOICES: [&str; 5] = ["always", "defer", "defer+madvise", "madvise", "never"];

/// `single_hugepage_flag_store`: `kstrtoul` (its error), then `> 1` EINVAL.
fn store_flag(slot: &'static AtomicU32) -> impl Fn(&[u8]) -> Result<(), crate::FsError> {
    move |buf| {
        let v = kstrtoull10(buf)?;
        if v > 1 {
            return Err(crate::FsError::InvalidData);
        }
        slot.store(v as u32, Ordering::Relaxed);
        Ok(())
    }
}

/// `max_ptes_{none,swap,shared}_store`: `if (err || v > HPAGE_PMD_NR - 1)
/// return -EINVAL;`.
fn store_max_ptes(slot: &'static AtomicU32) -> impl Fn(&[u8]) -> Result<(), crate::FsError> {
    move |buf| {
        let v = kstrtoull10(buf)?;
        if v > u64::from(HPAGE_PMD_NR - 1) {
            return Err(crate::FsError::InvalidData);
        }
        slot.store(v as u32, Ordering::Relaxed);
        Ok(())
    }
}

/// `__sleep_millisecs_store`: `kstrtouint`, any error is -EINVAL.
fn store_sleep_ms(slot: &'static AtomicU32) -> impl Fn(&[u8]) -> Result<(), crate::FsError> {
    move |buf| {
        slot.store(kstrtouint10(buf)?, Ordering::Relaxed);
        Ok(())
    }
}

fn show_u32(slot: &'static AtomicU32) -> impl Fn() -> String {
    move || format!("{}\n", slot.load(Ordering::Relaxed))
}

fn populate_thp_dir(mm: &Arc<Kobject>) {
    let thp = get_or_create_child(mm, "transparent_hugepage");
    // THP_ENABLED stores the index into THP_ENABLED_CHOICES reversed so the
    // default (0) is `never`; map both ways here.
    kobject_add_writable_attr(
        &thp,
        "enabled",
        || {
            thp_choices(
                &THP_ENABLED_CHOICES,
                2 - THP_ENABLED.load(Ordering::Relaxed),
            )
        },
        |buf| {
            // `enabled_store`: exactly one of the three, else -EINVAL.
            let v = if sysfs_streq(buf, "always") {
                2
            } else if sysfs_streq(buf, "madvise") {
                1
            } else if sysfs_streq(buf, "never") {
                0
            } else {
                return Err(crate::FsError::InvalidData);
            };
            THP_ENABLED.store(v, Ordering::Relaxed);
            Ok(())
        },
    );
    kobject_add_writable_attr(
        &thp,
        "defrag",
        || {
            let active = match THP_DEFRAG.load(Ordering::Relaxed) {
                4 => 0, // always
                3 => 1, // defer
                2 => 2, // defer+madvise
                1 => 3, // madvise
                _ => 4, // never
            };
            thp_choices(&THP_DEFRAG_CHOICES, active)
        },
        |buf| {
            // `defrag_store`, in its comparison order.
            let v = if sysfs_streq(buf, "always") {
                4
            } else if sysfs_streq(buf, "defer+madvise") {
                2
            } else if sysfs_streq(buf, "defer") {
                3
            } else if sysfs_streq(buf, "madvise") {
                1
            } else if sysfs_streq(buf, "never") {
                0
            } else {
                return Err(crate::FsError::InvalidData);
            };
            THP_DEFRAG.store(v, Ordering::Relaxed);
            Ok(())
        },
    );
    kobject_add_writable_attr(
        &thp,
        "use_zero_page",
        show_u32(&THP_USE_ZERO_PAGE),
        store_flag(&THP_USE_ZERO_PAGE),
    );
    kobject_add_attr(&thp, "hpage_pmd_size", || format!("{}\n", HPAGE_PMD_SIZE));
    kobject_add_writable_attr(
        &thp,
        "shrink_underused",
        show_u32(&THP_SHRINK_UNDERUSED),
        |buf| {
            // `split_underused_thp_store`: `kstrtobool`, -EINVAL on error.
            THP_SHRINK_UNDERUSED.store(u32::from(kstrtobool(buf)?), Ordering::Relaxed);
            Ok(())
        },
    );

    let khp = get_or_create_child(&thp, "khugepaged");
    kobject_add_writable_attr(
        &khp,
        "defrag",
        show_u32(&KHP_DEFRAG),
        store_flag(&KHP_DEFRAG),
    );
    for (name, slot) in [
        ("max_ptes_none", &KHP_MAX_PTES_NONE),
        ("max_ptes_swap", &KHP_MAX_PTES_SWAP),
        ("max_ptes_shared", &KHP_MAX_PTES_SHARED),
    ] {
        kobject_add_writable_attr(&khp, name, show_u32(slot), store_max_ptes(slot));
    }
    kobject_add_writable_attr(&khp, "pages_to_scan", show_u32(&KHP_PAGES_TO_SCAN), |buf| {
        // `pages_to_scan_store`: `if (err || !pages) return -EINVAL;`.
        let v = kstrtouint10(buf)?;
        if v == 0 {
            return Err(crate::FsError::InvalidData);
        }
        KHP_PAGES_TO_SCAN.store(v, Ordering::Relaxed);
        Ok(())
    });
    kobject_add_attr(&khp, "pages_collapsed", || "0\n".to_string());
    kobject_add_attr(&khp, "full_scans", || "0\n".to_string());
    for (name, slot) in [
        ("scan_sleep_millisecs", &KHP_SCAN_SLEEP_MS),
        ("alloc_sleep_millisecs", &KHP_ALLOC_SLEEP_MS),
    ] {
        kobject_add_writable_attr(&khp, name, show_u32(slot), store_sleep_ms(slot));
    }
}

/// Build a Linux-style CPU bitmap string (comma-separated 32-bit
/// hex words, high word first) for the CPUs whose SRAT proximity
/// domain is `node`. Empty mask renders as a single "0".
/// Linux ref: `node_read_cpumap` (drivers/base/node.c).
/// A CPU mask the way Linux prints `%*pb` over `nbits` bits (lib/vsprintf.c
/// `bitmap_string`): 32-bit chunks, high chunk first, comma-separated, each
/// chunk zero-padded to its own width — the leading chunk carries only
/// `nbits % 32` bits, so 16 CPUs print `ffff` and 40 print `ff,ffffffff`.
/// Every cpumask file (`Cpus_allowed`, node `cpumap`, the topology masks)
/// is sized by `nr_cpu_ids`; libnuma relies on them agreeing.
pub fn cpumask_pb(mask: &CpuMask, nbits: u32) -> String {
    format!("{}", mask.hex(nbits as usize))
}

/// The CPUs of proximity domain `node`.
fn node_cpus(node: u32) -> CpuMask {
    (0..smp::cpu_count().max(1))
        .filter(|&cpu| sysfs_cpu_node(cpu) == Some(node))
        .map(|cpu| cpu as usize)
        .collect()
}

fn node_cpumap_string(node: u32) -> String {
    format!(
        "{}\n",
        cpumask_pb(&node_cpus(node), smp::cpu_count().max(1))
    )
}

/// Build a Linux-style CPU list string ("0-7", "8-15", …) for the
/// CPUs in proximity domain `node`.
/// Linux ref: `node_read_cpulist` (drivers/base/node.c).
fn node_cpulist_string(node: u32) -> String {
    format!("{}\n", node_cpus(node).list())
}

/// Populate `/sys/devices/system/node/` with one `nodeN/` directory
/// per NUMA node plus `online` / `possible` summaries.
///
/// Per-node attributes:
/// - `distance`  — space-separated SLIT row (`node_distance(n, j)`).
/// - `meminfo`   — `Node N MemTotal/MemFree:` lines from the per-node
///   buddy free counts.
/// - `numastat`  — Linux-compatible per-node placement events.
/// - `vmstat`    — per-node free-page and placement counters.
/// - `cpulist` / `cpumap` — the CPUs in this proximity domain.
///
/// Linux ref: `drivers/base/node.c` (`register_node`,
/// `node_read_distance`, `node_read_meminfo`).
pub fn populate_numa_nodes() {
    let root = get_root();
    let devices = get_or_create_child(&root, "devices");
    let system = get_or_create_child(&devices, "system");
    let node_dir = get_or_create_child(&system, "node");
    let memory_dir = get_or_create_child(&system, "memory");
    kobject_add_attr(&memory_dir, "block_size_bytes", || {
        format!("{:x}\n", narf_memory::MEMORY_BLOCK_SIZE)
    });

    // Online membership is live: allocator hotplug updates are
    // immediately visible without rebuilding sysfs. `possible`
    // (Linux `node_states[N_POSSIBLE]`) is the set firmware made
    // present — online memory nodes plus CPU-only domains — not
    // every architectural slot: reporting `0-{MAX-1}` made
    // numactl/libnuma probe dozens of nodes that do not exist
    // (#3705 defect 19). NARF has no separate possible set from
    // SRAT hotplug flags yet, so present is the honest bound.
    kobject_add_attr(&node_dir, "online", numa_online_list);
    kobject_add_attr(&node_dir, "possible", || {
        node_mask_list(numa_has_memory_mask() | numa_has_cpu_mask())
    });
    kobject_add_attr(&node_dir, "has_cpu", || node_mask_list(numa_has_cpu_mask()));
    kobject_add_attr(&node_dir, "has_memory", || {
        node_mask_list(numa_has_memory_mask())
    });
    kobject_add_attr(&node_dir, "has_normal_memory", numa_online_list);
    kobject_add_attr(&node_dir, "has_high_memory", || "\n".to_string());

    let present = narf_memory::online_node_mask();
    for node in 0..narf_memory::FRAME_MAX_NUMA_NODES as u32 {
        if present & (1u64 << node) != 0 || node_cpulist_string(node) != "\n" {
            populate_numa_node(&node_dir, node);
        }
    }

    narf_memory::install_memory_hotplug_hook(refresh_memory_blocks);
    refresh_memory_blocks();

    // Linux memory-tier bus: default DRAM's abstract distance maps to device
    // id 4; each successively slower NARF tier occupies the next chunk.
    let virtual_dir = get_or_create_child(&devices, "virtual");
    let tier_bus = get_or_create_child(&virtual_dir, "memory_tiering");
    for tier in 0..narf_memory::FRAME_MAX_NUMA_NODES as u8 {
        if narf_memory::tier_nodes(tier) == 0 {
            continue;
        }
        let tier_obj = get_or_create_child(&tier_bus, &format!("memory_tier{}", 4 + tier));
        kobject_add_attr(&tier_obj, "nodelist", move || {
            node_mask_list(narf_memory::tier_nodes(tier))
        });
    }
}

fn populate_numa_node(node_dir: &Arc<Kobject>, node: u32) -> Arc<Kobject> {
    let name = format!("node{}", node);
    let kobj = get_or_create_child(node_dir, &name);
    hugetlb::populate_node(&kobj, node);

    kobject_add_attr(&kobj, "distance", move || {
        let online = narf_memory::online_node_mask();
        let online_cols = if online == 0 {
            1
        } else {
            u64::BITS - online.leading_zeros()
        };
        let cols = numa_node_count().max(online_cols).max(node + 1);
        let mut s = String::new();
        for to in 0..cols {
            if to > 0 {
                s.push(' ');
            }
            s.push_str(&format!("{}", node_distance(node, to)));
        }
        s.push('\n');
        s
    });

    let node_idx = node as usize;
    crate::writeback::init_node_stats(node_idx);
    let on_node = move |item: NodeStat| crate::writeback::node_page_state_on(Some(node_idx), item);
    kobject_add_attr(&kobj, "meminfo", move || {
        let total_pages = narf_memory::node_total(node_idx);
        let free_pages = narf_memory::node_free(node_idx).min(total_pages);
        let used_pages = total_pages.saturating_sub(free_pages);
        format!(
            "Node {n} MemTotal:       {tot} kB\n\
             Node {n} MemFree:        {free} kB\n\
             Node {n} MemUsed:        {used} kB\n\
             Node {n} Inactive(file): {file} kB\n\
             Node {n} Dirty:          {dirty} kB\n\
             Node {n} Writeback:      {writeback} kB\n\
             Node {n} FilePages:      {file} kB\n\
             Node {n} Mapped:         {mapped} kB\n",
            n = node_idx,
            file = on_node(NodeStat::FilePages) * 4,
            dirty = on_node(NodeStat::FileDirty) * 4,
            writeback = on_node(NodeStat::Writeback) * 4,
            mapped = on_node(NodeStat::FileMapped) * 4,
            tot = (total_pages as u64) * 4,
            free = (free_pages as u64) * 4,
            used = (used_pages as u64) * 4,
        )
    });

    kobject_add_attr(&kobj, "numastat", move || {
        let v = narf_memory::numa_node_stats(node_idx);
        format!(
            "numa_hit {}\n\
             numa_miss {}\n\
             numa_foreign {}\n\
             interleave_hit {}\n\
             local_node {}\n\
             other_node {}\n",
            v.numa_hit, v.numa_miss, v.numa_foreign, v.interleave_hit, v.local_node, v.other_node,
        )
    });

    kobject_add_attr(&kobj, "vmstat", move || {
        let v = narf_memory::numa_node_stats(node_idx);
        format!(
            "nr_free_pages {}\n\
             numa_hit {}\n\
             numa_miss {}\n\
             numa_foreign {}\n\
             numa_interleave {}\n\
             numa_local {}\n\
             numa_other {}\n\
             nr_mapped {}\n\
             nr_file_pages {}\n\
             nr_dirty {}\n\
             nr_writeback {}\n\
             nr_dirtied {}\n\
             nr_written {}\n",
            narf_memory::node_free(node_idx),
            v.numa_hit,
            v.numa_miss,
            v.numa_foreign,
            v.interleave_hit,
            v.local_node,
            v.other_node,
            on_node(NodeStat::FileMapped),
            on_node(NodeStat::FilePages),
            on_node(NodeStat::FileDirty),
            on_node(NodeStat::Writeback),
            on_node(NodeStat::Dirtied),
            on_node(NodeStat::Written),
        )
    });

    kobject_add_attr(&kobj, "cpulist", move || node_cpulist_string(node));
    kobject_add_attr(&kobj, "cpumap", move || node_cpumap_string(node));

    // Linux exposes reciprocal CPU/node membership links.  perf does not
    // derive its live cpu->node map from `cpulist`: cpu__setup_cpunode_map()
    // walks nodeN and accepts only DT_LNK entries named cpuM.
    let cpu_count = smp::cpu_count().max(1);
    for cpu in 0..cpu_count {
        if sysfs_cpu_node(cpu) == Some(node) {
            let cpu_name = format!("cpu{}", cpu);
            kobj.add_symlink(cpu_name.clone(), format!("../../cpu/{cpu_name}"));
        }
    }
    kobj
}

/// Add or refresh Linux memory-block objects after a committed allocator
/// hotplug transition. Kobjects persist while offline, matching Linux's
/// memory-block identity; their state closures query the live topology.
pub fn refresh_memory_blocks() {
    let root = get_root();
    let devices = get_or_create_child(&root, "devices");
    let system = get_or_create_child(&devices, "system");
    let node_dir = get_or_create_child(&system, "node");
    let memory_dir = get_or_create_child(&system, "memory");

    // Membership comes from authoritative physical boot/hotplug ranges
    // classified through SRAT or the hotplug transaction, never CPU topology.
    for block in narf_memory::memory_blocks() {
        let name = format!("memory{}", block.id);
        let memory = get_or_create_child(&memory_dir, &name);
        let block_id = block.id;
        let start = block.start;
        kobject_add_attr(&memory, "phys_index", move || {
            format!("{:x}\n", start / narf_memory::MEMORY_BLOCK_SIZE)
        });
        kobject_add_attr(&memory, "state", move || {
            if memory_block_online(block_id) {
                "online\n".into()
            } else {
                "offline\n".into()
            }
        });
        kobject_add_attr(&memory, "online", move || {
            if memory_block_online(block_id) {
                "1\n".into()
            } else {
                "0\n".into()
            }
        });
        kobject_add_attr(&memory, "removable", || "0\n".into());
        kobject_add_attr(&memory, "valid_zones", || "Normal\n".into());

        let node = populate_numa_node(&node_dir, block.node as u32);
        // Linux exposes node membership as `nodeN/memoryM` symlinks. perf's
        // build_mem_topology() enumerates these directory entries and treats
        // their numeric suffixes as the physical memory-block bitmap.
        node.add_symlink(name.clone(), format!("../../memory/{}", name));
    }
}

fn memory_block_online(id: u64) -> bool {
    narf_memory::memory_blocks()
        .into_iter()
        .find(|block| block.id == id)
        .is_some_and(|block| block.online)
}

/// Populate Linux's manual weighted-interleave controls under
/// `/sys/kernel/mm/mempolicy/weighted_interleave/nodeN`.
pub fn populate_weighted_interleave() {
    const NODE_ATTRS: [&str; 16] = [
        "node0", "node1", "node2", "node3", "node4", "node5", "node6", "node7", "node8", "node9",
        "node10", "node11", "node12", "node13", "node14", "node15",
    ];

    let root = get_root();
    let kernel = get_or_create_child(&root, "kernel");
    let mm = get_or_create_child(&kernel, "mm");
    let mempolicy = get_or_create_child(&mm, "mempolicy");
    let weighted = get_or_create_child(&mempolicy, "weighted_interleave");
    let count = narf_memory::FRAME_MAX_NUMA_NODES.min(NODE_ATTRS.len());

    kobject_add_writable_attr(
        &weighted,
        "auto",
        || format!("{}\n", narf_memory::interleave_auto()),
        |data| {
            let text = core::str::from_utf8(data)
                .map_err(|_| crate::FsError::InvalidData)?
                .trim();
            let enabled = if ["1", "y", "yes", "true", "on"]
                .iter()
                .any(|value| text.eq_ignore_ascii_case(value))
            {
                true
            } else if ["0", "n", "no", "false", "off"]
                .iter()
                .any(|value| text.eq_ignore_ascii_case(value))
            {
                false
            } else {
                return Err(crate::FsError::InvalidData);
            };
            narf_memory::set_interleave_auto(enabled).map_err(|_| crate::FsError::InvalidData)
        },
    );

    for (node, &name) in NODE_ATTRS[..count].iter().enumerate() {
        kobject_add_writable_attr(
            &weighted,
            name,
            move || format!("{}\n", narf_memory::interleave_weight(node).unwrap_or(1)),
            move |data| {
                let text = core::str::from_utf8(data).map_err(|_| crate::FsError::InvalidData)?;
                let weight = text
                    .trim()
                    .parse::<u8>()
                    .map_err(|_| crate::FsError::InvalidData)?;
                narf_memory::set_interleave_weight(node, weight)
                    .map_err(|_| crate::FsError::InvalidData)
            },
        );
    }
}

// ── CPU topology helpers ──────────────────────────────────────────────

/// Build a Linux-style CPU range string for a contiguous range [0, n).
/// Returns "0" for n==1, "0-{n-1}" for n>1.
/// Linux ref: `cpumap.h` / `lib/cpumask.c` `cpumask_scnprintf`.
fn cpu_range_string(n: u32) -> String {
    if n <= 1 {
        "0\n".to_string()
    } else {
        format!("0-{}\n", n - 1)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct CpuLocation {
    package: u32,
    core: u32,
    die: Option<CpuDie>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct CpuDie {
    id: u32,
    amd_node: Option<u32>,
}

impl CpuLocation {
    // Linux topo_set_ids(): a package-relative core number from the
    // system-wide APIC address layout. Gaps in APIC IDs are significant.
    #[cfg(target_arch = "x86_64")]
    fn from_apic(
        apic: u32,
        smt_shift: u8,
        die_shift: u8,
        package_shift: u8,
        amd_node: Option<u32>,
    ) -> Self {
        Self {
            package: apic >> package_shift,
            core: (apic & ((1u32 << package_shift) - 1)) >> smt_shift,
            die: Some(CpuDie {
                id: apic >> die_shift,
                amd_node,
            }),
        }
    }
}

#[cfg(target_arch = "x86_64")]
fn cpu_locations(n: u32) -> Option<Vec<CpuLocation>> {
    use narf_arch::x86_64::topology::{discover, LevelKind};
    let layout = discover();
    let mut smt_shift = None;
    let mut die_shift = 0;
    let mut package_shift = 0;
    let mut has_core = false;
    for level in layout.levels.iter().flatten() {
        if level.logical_at_this_level == 0 || level.apic_shift < package_shift {
            return None;
        }
        package_shift = level.apic_shift;
        // topo_shift_apicid(DIE) removes all levels below the die.
        if matches!(
            level.kind,
            LevelKind::Smt | LevelKind::Core | LevelKind::Module | LevelKind::Tile
        ) {
            die_shift = level.apic_shift;
        }
        match level.kind {
            LevelKind::Smt => smt_shift = Some(level.apic_shift),
            LevelKind::Core => has_core = true,
            LevelKind::Invalid => return None,
            _ => {}
        }
    }
    let smt_shift = smt_shift.filter(|_| has_core)?;
    (0..n)
        .map(|cpu| {
            let apic = narf_interrupts::apic_id_of_cpu(cpu as usize)?;
            let amd_node = narf_arch::x86_64::cache_topology::cpu_amd_die_node(cpu as usize);
            Some(CpuLocation::from_apic(
                apic,
                smt_shift,
                die_shift,
                package_shift,
                amd_node,
            ))
        })
        .collect()
}

#[cfg(not(target_arch = "x86_64"))]
fn cpu_locations(_: u32) -> Option<Vec<CpuLocation>> {
    None
}

/// Populate CPU IDs, online state, and the modern and legacy Linux sibling
/// masks. Extended x86 topology and the MADT logical CPU map distinguish
/// sockets and SMT siblings, including sparse APIC IDs on hybrid CPUs.
pub fn populate_cpu_devices() {
    #[cfg(target_arch = "x86_64")]
    machinecheck::populate();
    let n = smp::cpu_count().clamp(1, narf_lib::percpu::MAX_CPUS as u32);
    let root = get_root();
    match cpu_locations(n) {
        Some(locations) => {
            let cpu = populate_cpu_devices_with(&root, &locations, smp::online_bitmap);
            populate_smt(&cpu, &locations, smp::online_bitmap);
        }
        None => {
            populate_cpu_devices_with(&root, &flat_cpu_locations(n), smp::online_bitmap);
        }
    }
    #[cfg(target_arch = "aarch64")]
    cpu_arm64::record_online(n);
}

fn flat_cpu_locations(n: u32) -> Vec<CpuLocation> {
    (0..n)
        .map(|core| CpuLocation {
            package: 0,
            core,
            die: None,
        })
        .collect()
}

pub(super) fn populate_test_cpu_devices() {
    let locations = flat_cpu_locations(smp::cpu_count().max(1));
    populate_cpu_devices_with(&get_root(), &locations, || CpuMask::FULL);
}

fn populate_cpu_devices_with(
    root: &Arc<Kobject>,
    locations: &[CpuLocation],
    online_mask: fn() -> CpuMask,
) -> Arc<Kobject> {
    let devices = get_or_create_child(root, "devices");
    let system = get_or_create_child(&devices, "system");
    let cpu_dir = get_or_create_child(&system, "cpu");

    let n = locations.len() as u32;

    // ── /sys/devices/system/cpu/online|possible|present ──────────────
    kobject_add_attr(&cpu_dir, "online", move || {
        cpu_list(&online_mask(), n as usize)
    });
    // NARF assigns contiguous logical IDs to the CPUs admitted for boot.
    // Parking an AP changes online state while leaving it eligible for restart.
    for name in ["possible", "present", "enabled"] {
        kobject_add_attr(&cpu_dir, name, move || cpu_range_string(n));
    }

    // Linux drivers/base/cpu.c: offline is possible minus online; kernel_max
    // is a build limit even on a uniprocessor boot.
    kobject_add_attr(&cpu_dir, "offline", move || {
        cpu_list(&!online_mask(), n as usize)
    });
    kobject_add_attr(&cpu_dir, "kernel_max", || {
        format!("{}\n", narf_lib::percpu::MAX_CPUS - 1)
    });
    // There is no system-wide domain isolation or kernel-noise CPU mask.
    // Affinity of individual kernel workers does not change either list.
    for name in ["isolated", "housekeeping"] {
        kobject_add_attr(&cpu_dir, name, || String::from("\n"));
    }

    // drivers/base/cpu.c (CONFIG_GENERIC_CPU_AUTOPROBE): print_cpu_modalias.
    #[cfg(target_arch = "x86_64")]
    kobject_add_attr(&cpu_dir, "modalias", crate::procfs::cpu_modalias);
    #[cfg(target_arch = "x86_64")]
    vulnerabilities::populate(&cpu_dir, online_mask);
    #[cfg(target_arch = "x86_64")]
    speculation_control::populate(&cpu_dir, locations, online_mask);
    #[cfg(target_arch = "aarch64")]
    cpu_arm64::populate(&cpu_dir, n, online_mask);

    // ── /sys/devices/system/cpu/cpu<N>/ ──────────────────────────────
    // Each topology set is built once and shared by its members.
    #[cfg(target_arch = "x86_64")]
    let speculation_cores = speculation_control::core_domains(locations, online_mask);
    let packages = group_masks(locations, |l| l.package);
    let dies = group_masks(locations, |l| (l.package, l.die));
    let cores = group_masks(locations, |l| (l.package, l.core));
    for cpu in 0..n {
        let cpu_name = format!("cpu{}", cpu);
        let cpu_kobj = get_or_create_child(&cpu_dir, &cpu_name);
        #[cfg(target_arch = "x86_64")]
        cacheinfo::populate(&cpu_kobj, cpu, n, online_mask);
        #[cfg(target_arch = "x86_64")]
        speculation_control::populate_cpu(&cpu_kobj, cpu, &speculation_cores);

        if let Some(node) = sysfs_cpu_node(cpu) {
            // Match Linux's cpuN/nodeM backlink.  The node-side cpuN link is
            // installed by populate_numa_node() and is the one consumed by
            // perf stat --per-node.
            let node_name = format!("node{}", node);
            cpu_kobj.add_symlink(node_name.clone(), format!("../../node/{node_name}"));
        }

        // Linux omits the per-CPU online attribute for cpu0 (the boot CPU
        // is always online and has no hotplug sysfs interface).
        // Linux ref: `drivers/base/cpu.c` `register_cpu(hotpluggable=false)`
        // for cpu0 on most arches.
        if cpu != 0 {
            kobject_add_attr(&cpu_kobj, "online", move || {
                format!("{}\n", u8::from(online_mask().contains(cpu as usize)))
            });
        }

        // ── topology/ ────────────────────────────────────────────────
        let topo = get_or_create_child(&cpu_kobj, "topology");

        let location = locations[cpu as usize];
        kobject_add_attr(&topo, "core_id", move || format!("{}\n", location.core));
        kobject_add_attr(&topo, "physical_package_id", move || {
            format!("{}\n", location.package)
        });
        let core = cores[cpu as usize].clone();
        let package = packages[cpu as usize].clone();
        let die = dies[cpu as usize].clone();
        let register_mask = |name, list, mask: Arc<CpuMask>| {
            let online_peers = move || {
                let online = online_mask();
                if online.contains(cpu as usize) {
                    *mask & online
                } else {
                    CpuMask::EMPTY
                }
            };
            let peers = online_peers.clone();
            kobject_add_attr(&topo, name, move || {
                format!("{}\n", cpumask_pb(&peers(), n))
            });
            kobject_add_attr(&topo, list, move || cpu_list(&online_peers(), n as usize));
        };
        for (name, list, mask) in [
            #[cfg(target_arch = "x86_64")]
            (
                "cluster_cpus",
                "cluster_cpus_list",
                Arc::new(cacheinfo::cluster(&topo, cpu, n, &core)),
            ),
            ("core_cpus", "core_cpus_list", core.clone()),
            ("thread_siblings", "thread_siblings_list", core),
            ("package_cpus", "package_cpus_list", package.clone()),
            ("core_siblings", "core_siblings_list", package),
        ] {
            register_mask(name, list, mask);
        }
        if let Some(cpu_die) = location.die {
            kobject_add_attr(&topo, "die_id", move || format!("{}\n", cpu_die.id));
            register_mask("die_cpus", "die_cpus_list", die);
        }
    }
    cpu_dir
}

/// For each CPU of `locations`, the set of CPUs whose `key` equals its own,
/// one shared allocation per distinct key.
fn group_masks<K: PartialEq>(
    locations: &[CpuLocation],
    key: impl Fn(&CpuLocation) -> K,
) -> Vec<Arc<CpuMask>> {
    let mut groups: Vec<(K, CpuMask)> = Vec::new();
    let mut group_of = Vec::with_capacity(locations.len());
    for (cpu, location) in locations.iter().enumerate() {
        let k = key(location);
        let g = match groups.iter().position(|(gk, _)| *gk == k) {
            Some(g) => g,
            None => {
                groups.push((k, CpuMask::EMPTY));
                groups.len() - 1
            }
        };
        groups[g].1.set(cpu);
        group_of.push(g);
    }
    let shared: Vec<Arc<CpuMask>> = groups.into_iter().map(|(_, m)| Arc::new(m)).collect();
    group_of.into_iter().map(|g| shared[g].clone()).collect()
}

fn populate_smt(cpu: &Arc<Kobject>, locations: &[CpuLocation], online: fn() -> CpuMask) {
    let mut cores: Vec<(CpuLocation, CpuMask)> = Vec::new();
    for (id, &location) in locations.iter().enumerate() {
        if let Some((_, mask)) = cores.iter_mut().find(|(core, _)| *core == location) {
            mask.set(id);
        } else {
            cores.push((location, CpuMask::single(id)));
        }
    }
    let smt = get_or_create_child(cpu, "smt");
    kobject_add_attr(&smt, "active", move || {
        let mask = online();
        let active = cores
            .iter()
            .any(|(_, siblings)| (*siblings & mask).count() > 1);
        format!("{}\n", u8::from(active))
    });
    // Match Linux's CPU_SMT_NOT_IMPLEMENTED for kernels without a system
    // SMT hotplug controller (kernel/cpu.c).
    kobject_add_writable_attr(
        &smt,
        "control",
        || String::from("notimplemented\n"),
        |_| Err(crate::FsError::NoDevice),
    );
}

#[cfg(target_arch = "x86_64")]
fn smoke_sysfs_lscpu_siblings() -> TestResult {
    // Two sockets, sparse APIC IDs, BSP-first logical ordering, an SMT pair
    // and a single-threaded core. Logical CPU 4 is offline.
    let locations = [18, 0, 1, 16, 17].map(|id| CpuLocation::from_apic(id, 1, 1, 4, None));
    let root = Kobject::new_root("sys");
    populate_cpu_devices_with(&root, &locations, || CpuMask::from_u64(0b01111));
    let cpu_dir = root
        .get_child("devices")
        .unwrap()
        .get_child("system")
        .unwrap()
        .get_child("cpu")
        .unwrap();
    populate_smt(&cpu_dir, &locations, || CpuMask::from_u64(0b01111));
    let smt = cpu_dir.get_child("smt").unwrap();
    if smt.attr_show("active").as_deref() != Some("1\n")
        || cpu_dir.attr_show("offline").as_deref() != Some("4\n")
    {
        return TestResult::Fail("incorrect SMT state or offline CPU list");
    }
    if smt.attr_show("control").as_deref() != Some("notimplemented\n")
        || smt.attr_store("control", b"off") != Some(Err(crate::FsError::NoDevice))
    {
        return TestResult::Fail("SMT control must report the missing hotplug controller");
    }
    populate_smt(&cpu_dir, &locations, || CpuMask::from_u64(0b01011));
    if smt.attr_show("active").as_deref() != Some("0\n") {
        return TestResult::Fail("SMT must be inactive when only one thread per core is online");
    }
    if cpu_dir.attr_show("online").as_deref() != Some("0-3\n") {
        return TestResult::Fail("lscpu online list includes an offline CPU");
    }
    for (cpu, core, socket, threads, package, package_list) in [
        (0, "1\n", "1\n", "01\n", "09\n", "0,3\n"),
        (1, "0\n", "0\n", "06\n", "06\n", "1-2\n"),
        (2, "0\n", "0\n", "06\n", "06\n", "1-2\n"),
        (3, "0\n", "1\n", "08\n", "09\n", "0,3\n"),
        (4, "0\n", "1\n", "00\n", "00\n", "\n"),
    ] {
        let topo = cpu_dir
            .get_child(&format!("cpu{cpu}"))
            .unwrap()
            .get_child("topology")
            .unwrap();
        for (attr, value) in [
            ("core_id", core),
            ("physical_package_id", socket),
            ("thread_siblings", threads),
            ("core_cpus", threads),
            ("core_siblings", package),
            ("package_cpus", package),
            ("core_siblings_list", package_list),
            ("package_cpus_list", package_list),
        ] {
            if topo.attr_show(attr).as_deref() != Some(value) {
                return TestResult::Fail("lscpu core/package ID or online sibling mask is wrong");
            }
        }
        let die_id = ["9\n", "0\n", "0\n", "8\n", "8\n"][cpu];
        if topo.attr_show("die_id").as_deref() != Some(die_id)
            || topo.attr_show("die_cpus").as_deref() != Some(threads)
        {
            return TestResult::Fail("incorrect die ID or online sibling mask");
        }
    }
    let amd = Kobject::new_root("sys");
    let locations = [
        CpuLocation::from_apic(0, 1, 4, 4, Some(0)),
        CpuLocation::from_apic(2, 1, 4, 4, Some(1)),
    ];
    let cpu_dir = populate_cpu_devices_with(&amd, &locations, || CpuMask::from_u64(3));
    let topo = cpu_dir
        .get_child("cpu1")
        .unwrap()
        .get_child("topology")
        .unwrap();
    if topo.attr_show("die_id").as_deref() != Some("0\n")
        || topo.attr_show("die_cpus_list").as_deref() != Some("1\n")
        || topo.attr_show("package_cpus_list").as_deref() != Some("0-1\n")
    {
        return TestResult::Fail("AMD sibling masks must distinguish nodes sharing an APIC die ID");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("filesystem/sysfs/lscpu", smoke_sysfs_lscpu_siblings);

/// The directory of an Arm PMUv3 (`armpmu_common_attr_group` in
/// drivers/perf/arm_pmu.c, `armv8_pmuv3_{format,events,caps}_attr_group` in
/// drivers/perf/arm_pmuv3.c). `caps/branches` shows only with a branch record
/// buffer in use, which NARF has not.
#[cfg(target_arch = "aarch64")]
pub(crate) fn populate_arm_pmu(
    devices: &Arc<Kobject>,
    pmu: &'static narf_arch::aarch64::pmu::ArmPmu,
) {
    use narf_arch::aarch64::pmu_events::{EVENT_ATTRS, FORMAT_ATTRS};
    let dir = get_or_create_child(devices, &pmu.name);
    kobject_add_attr(&dir, "type", move || alloc::format!("{}\n", pmu.type_));
    kobject_add_attr(&dir, "cpus", move || {
        cpu_list(&pmu.cpus, narf_lib::smp::cpu_id_bound())
    });
    perf_pmus::add_mux_interval_attr(&dir, &pmu.mux_interval);
    let format = get_or_create_child(&dir, "format");
    for &(name, field) in &FORMAT_ATTRS {
        kobject_add_attr(&format, name, move || String::from(field));
    }
    let events = get_or_create_child(&dir, "events");
    for &(name, id) in &EVENT_ATTRS {
        if pmu.caps.event_visible(id) {
            kobject_add_attr(&events, name, move || alloc::format!("event=0x{id:04x}\n"));
        }
    }
    let caps = get_or_create_child(&dir, "caps");
    for (name, value) in [
        ("slots", pmu.caps.slots()),
        ("bus_slots", pmu.caps.bus_slots()),
        ("bus_width", pmu.caps.bus_width()),
        ("threshold_max", pmu.caps.threshold_max()),
    ] {
        kobject_add_attr(&caps, name, move || alloc::format!("0x{value:08x}\n"));
    }
}

/// Populate the Linux perf event-source discovery tree.
///
/// The core PMUs follow Linux's registration: on x86_64 `perf_x86` builds
/// `cpu`, or `cpu_core` + `cpu_atom` on a hybrid Intel part, from the
/// boot CPU's PMU identification and the core-PMU topology
/// (`narf_arch::x86_64::pmu_hybrid`), and on aarch64 there is one directory
/// for each PMU firmware describes (`populate_arm_pmu`). No core PMU has a
/// `cpumask` file: perf (`pmu_is_uncore`, tools/perf/util/pmu.c) takes any PMU
/// that has one for an uncore PMU and forces system-wide counting on it.
///
/// The directory set is decided here, not at read time: the per-CPU core
/// types it depends on are recorded during SMP bring-up (`start_aps` runs
/// before the `Stage::Fs` initcall that calls this), and a later call
/// reconciles it. The hybrid `cpus` lists are computed at read time.
pub fn populate_perf_event_sources() {
    let root = get_root();
    let bus = get_or_create_child(&root, "bus");
    let event_source = get_or_create_child(&bus, "event_source");
    let devices = get_or_create_child(&event_source, "devices");

    #[cfg(target_arch = "x86_64")]
    perf_x86::populate_core_pmus(
        &devices,
        &perf_x86::X86PmuIdent::sample(),
        narf_arch::x86_64::pmu_hybrid::topology,
    );
    #[cfg(target_arch = "aarch64")]
    for pmu in narf_arch::aarch64::pmu::pmus() {
        populate_arm_pmu(&devices, pmu);
    }

    let software = get_or_create_child(&devices, "software");
    kobject_add_attr(&software, "type", || "1\n".to_string());

    // NARF typed trace events and dynamic-probe IDs share Linux's tracepoint
    // perf type. The generic format lets upstream perf select an authoritative
    // numeric ID without inventing Linux tracefs event names.
    let narf_trace = get_or_create_child(&devices, "narf_trace");
    kobject_add_attr(&narf_trace, "type", || "2\n".to_string());
    let trace_format = get_or_create_child(&narf_trace, "format");
    kobject_add_attr(&trace_format, "id", || "config:0-63\n".to_string());

    // LINUX-GAP: no `kprobe` and `uprobe` PMU, as in Linux without
    // CONFIG_KPROBE_EVENTS and CONFIG_UPROBE_EVENTS.
    perf_pmus::add_common_attrs(&devices);
    perf_pmus::publish_registered(&devices);
}

// ── x86 core PMUs (/sys/bus/event_source/devices/{cpu,cpu_core,cpu_atom}) ──

/// The x86 core-PMU sysfs devices, attribute for attribute as Linux builds
/// them: arch/x86/events/core.c `x86_pmu_attr_groups` (`format`, `events`
/// with `is_visible`, `caps/max_precise`) merged with the `attr_update`
/// list intel/core.c `intel_pmu_init` selects — `attr_update` on a
/// non-hybrid part, `hybrid_attr_update` (per-PMU `events`/`format`
/// extras, `caps/pmu_name`, `cpus`) on a hybrid one.
///
/// Inputs are the boot CPU's identification ([`X86PmuIdent`]) and the
/// core-PMU topology (`narf_arch::x86_64::pmu_hybrid::Topology`), both
/// passed in so the layout can be generated for any part under test.
#[cfg(target_arch = "x86_64")]
pub use perf_x86::{install_perf_rdpmc_hooks, PerfRdpmcHooks};

#[cfg(target_arch = "x86_64")]
pub(crate) mod perf_x86 {
    use alloc::format;
    use alloc::string::{String, ToString};
    use alloc::sync::Arc;

    use narf_arch::x86_64::pmu_hybrid::{CorePmu, Topology};

    use super::{
        cpu_list, get_or_create_child, kobject_add_attr, kobject_add_writable_attr, smp, Kobject,
    };
    use crate::FsError;
    use narf_lib::sync::IrqSafeSpinLock;

    /// The cpu PMU's `rdpmc` attribute as the perf core serves it: Linux
    /// `get_attr_rdpmc` and the part of `set_attr_rdpmc` after `kstrtoul`.
    #[derive(Clone, Copy, Debug)]
    pub struct PerfRdpmcHooks {
        /// `x86_pmu.attr_rdpmc`.
        pub show: fn() -> u64,
        /// Apply a parsed value: `EINVAL` above 2, else every CPU's CR4.PCE
        /// is decided again.
        pub store: fn(u64) -> Result<(), FsError>,
    }

    static PERF_RDPMC_HOOKS: IrqSafeSpinLock<Option<PerfRdpmcHooks>> = IrqSafeSpinLock::new(None);

    /// Install the `rdpmc` attribute's hooks. The attribute is published
    /// with the PMU directories whether or not they are installed yet; until
    /// they are it reads Linux's default 1 and refuses writes.
    pub fn install_perf_rdpmc_hooks(hooks: PerfRdpmcHooks) {
        swap_perf_rdpmc_hooks(Some(hooks));
    }

    /// Replace the `rdpmc` hooks, returning the previous ones.
    pub(crate) fn swap_perf_rdpmc_hooks(hooks: Option<PerfRdpmcHooks>) -> Option<PerfRdpmcHooks> {
        core::mem::replace(&mut *PERF_RDPMC_HOOKS.lock(), hooks)
    }

    /// `kstrtoul(buf, 0, &val)`: an optional `+`, a `0x` (hex) or `0`
    /// (octal) prefix choosing the base, at least one digit, one optional
    /// trailing newline. `ERANGE` when the value does not fit.
    fn kstrtoul(buf: &[u8]) -> Result<u64, FsError> {
        let s = buf.strip_prefix(b"+").unwrap_or(buf);
        let (base, digits) = match s {
            [b'0', x, d, ..] if (*x | 0x20) == b'x' && d.is_ascii_hexdigit() => (16, &s[2..]),
            [b'0', ..] => (8, s),
            _ => (10, s),
        };
        let mut value: Option<u64> = Some(0);
        let mut n = 0;
        for &c in digits {
            let Some(d) = (c as char).to_digit(base) else {
                break;
            };
            value = value
                .and_then(|v| v.checked_mul(u64::from(base)))
                .and_then(|v| v.checked_add(u64::from(d)));
            n += 1;
        }
        if n == 0 || !matches!(&digits[n..], [] | [b'\n']) {
            return Err(FsError::InvalidData);
        }
        value.ok_or(FsError::OutOfRange)
    }

    /// `DEVICE_ATTR(rdpmc, S_IRUSR | S_IWUSR, get_attr_rdpmc,
    /// set_attr_rdpmc)` of `x86_pmu_attr_group`, which every core PMU
    /// carries.
    fn add_rdpmc(dir: &Kobject) {
        dir.modes.lock().insert("rdpmc", 0o600);
        kobject_add_writable_attr(
            dir,
            "rdpmc",
            || {
                let hooks = *PERF_RDPMC_HOOKS.lock();
                format!("{}\n", hooks.map_or(1, |hooks| (hooks.show)()))
            },
            |buf| {
                let value = kstrtoul(buf)?;
                // `x86_pmu.attr_rdpmc_broken` is set only for P6 parts.
                let hooks = *PERF_RDPMC_HOOKS.lock();
                let hooks = hooks.ok_or(FsError::OperationNotSupported)?;
                (hooks.store)(value)
            },
        );
    }

    /// `X86_RAW_EVENT_MASK`: the `config_mask` every PMU starts with.
    const X86_RAW_EVENT_MASK: u64 = narf_arch::x86_64::pmu_events::X86_RAW_EVENT_MASK;
    /// `ARCH_PERFMON_EVENTSEL_EQ`.
    const ARCH_PERFMON_EVENTSEL_EQ: u64 = 1 << 36;
    /// `ARCH_PERFMON_EVENTSEL_UMASK2`.
    const ARCH_PERFMON_EVENTSEL_UMASK2: u64 = 0xff << 40;
    /// `ARCH_PERFMON_EVENTS_COUNT`: `intel_pmu_init` gives up below it.
    const ARCH_PERFMON_EVENTS_COUNT: u32 = 7;
    /// `MSR_IA32_PERF_CAPABILITIES`.
    const MSR_IA32_PERF_CAPABILITIES: u32 = 0x345;
    /// `union perf_capabilities` (arch/x86/events/perf_event.h) bits.
    const PERF_CAP_PERF_METRICS: u64 = 1 << 15;
    const PERF_CAP_ANYTHREAD_DEPRECATED: u64 = 1 << 18;
    const PERF_CAP_RDPMC_METRICS_CLEAR: u64 = 1 << 19;

    /// `enum hybrid_pmu_type`: `hybrid_small` (the Atom PMU, hybrid index
    /// `X86_HYBRID_PMU_ATOM_IDX` = 0), `hybrid_big` (the Core PMU, index 1)
    /// and `hybrid_tiny` (index 2).
    const SMALL: u8 = 1 << 0;
    const BIG: u8 = 1 << 1;
    const TINY: u8 = 1 << 2;
    const BIG_SMALL: u8 = BIG | SMALL;
    const SMALL_TINY: u8 = SMALL | TINY;
    const BIG_SMALL_TINY: u8 = BIG | SMALL | TINY;

    /// What `intel_pmu_init` (and `init_intel`) read from the boot CPU.
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub(crate) struct X86PmuIdent {
        /// `X86_VENDOR_INTEL`. Other vendors have AMD's `cpu` PMU.
        pub(crate) intel: bool,
        /// `boot_cpu_data.x86` (display family).
        pub(crate) family: u16,
        /// `boot_cpu_data.x86_model` (display model).
        pub(crate) model: u16,
        /// CPUID 0xA EAX, EBX, EDX; zero when `cpuid_level` is below 0xA.
        pub(crate) leaf_0a: [u32; 3],
        /// `X86_FEATURE_RTM` (CPUID 7.0 EBX bit 11).
        pub(crate) rtm: bool,
        /// `MSR_IA32_PERF_CAPABILITIES` when `X86_FEATURE_PDCM`, else 0.
        pub(crate) perf_capabilities: u64,
        /// CPUID 0x23 as `update_pmu_cap` reads it, when
        /// `X86_FEATURE_ARCH_PERFMON_EXT` (CPUID 7.1 EAX bit 8) is set.
        pub(crate) perfmon_ext: Option<PerfmonExt>,
        /// The logical CPU the leaves were read on.
        pub(crate) cpu: usize,
        /// `x86_pmu.lbr_nr` of an AMD CPU, 0 without branch records.
        pub(crate) branches: usize,
    }

    /// The part of CPUID leaf 0x23 (`ARCH_PERFMON_EXT_LEAF`) that reaches
    /// sysfs.
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub(crate) struct PerfmonExt {
        /// Sub-leaf 0 EBX (`union cpuid35_ebx`: `umask2` bit 0, `eq` bit 1).
        pub(crate) ebx: u32,
        /// `intel_pmu_has_acr`: sub-leaf 0 EAX `acr_subleaf` is set and
        /// sub-leaf 2's ECX/EDX (`acr_cause_mask64`) are not both zero.
        pub(crate) acr: bool,
    }

    impl X86PmuIdent {
        /// Read the identification on the current CPU (the boot CPU when
        /// called from the `Stage::Fs` initcall).
        pub(crate) fn sample() -> Self {
            use narf_arch::x86_64::cpuid::cpuid;
            // SAFETY: CPUID is legal at CPL 0; leaf 0 is always defined.
            let max = unsafe { cpuid(0, 0) }.0;
            let leaf = |index: u32, sub: u32| {
                if index > max {
                    return (0, 0, 0, 0);
                }
                // SAFETY: CPUID is legal at CPL 0; `index` is a basic leaf
                // the CPU enumerates.
                unsafe { cpuid(index, sub) }
            };
            let id = narf_arch::x86_64::ident::read();
            let intel = id.vendor == narf_arch::x86_64::ident::Vendor::Intel;
            let (_, _, ecx_1, _) = leaf(1, 0);
            let (_, ebx_7, _, _) = leaf(7, 0);
            let (eax_7_1, _, _, _) = leaf(7, 1);
            let (eax_a, ebx_a, _, edx_a) = leaf(0xa, 0);
            // intel_pmu_init: rdmsrq(MSR_IA32_PERF_CAPABILITIES) under
            // X86_FEATURE_PDCM (CPUID 1 ECX bit 15).
            let perf_capabilities = if intel && ecx_1 & (1 << 15) != 0 {
                narf_arch::x86_64::msr::rdmsr_or_gp(MSR_IA32_PERF_CAPABILITIES).unwrap_or(0)
            } else {
                0
            };
            let perfmon_ext = (intel && eax_7_1 & (1 << 8) != 0).then(|| {
                let (eax, ebx, _, _) = leaf(0x23, 0);
                let (_, _, ecx_2, edx_2) = if eax & (1 << 2) != 0 {
                    leaf(0x23, 2)
                } else {
                    (0, 0, 0, 0)
                };
                PerfmonExt {
                    ebx,
                    acr: ecx_2 | edx_2 != 0,
                }
            });
            Self {
                intel,
                family: id.family,
                model: id.model,
                leaf_0a: [eax_a, ebx_a, edx_a],
                rtm: ebx_7 & (1 << 11) != 0,
                perf_capabilities,
                perfmon_ext,
                cpu: narf_lib::percpu::current_cpu(),
                branches: narf_arch::x86_64::pmu_lbr::depth(),
            }
        }

        /// `x86_pmu.version`: CPUID 0xA EAX[7:0].
        fn version(&self) -> u32 {
            self.leaf_0a[0] & 0xff
        }

        /// Whether `intel_pmu_init` registers a PMU: `init_intel` sets
        /// `X86_FEATURE_ARCH_PERFMON` only for a non-zero version with more
        /// than one counter, and `intel_pmu_init` returns `-ENODEV` when
        /// EAX's `mask_length` is below `ARCH_PERFMON_EVENTS_COUNT`.
        fn has_intel_pmu(&self) -> bool {
            let eax = self.leaf_0a[0];
            eax & 0xff != 0 && (eax >> 8) & 0xff > 1 && eax >> 24 >= ARCH_PERFMON_EVENTS_COUNT
        }

        /// `x86_pmu.intel_cap.anythread_deprecated`: CPUID 0xA EDX bit 15
        /// from version 5 on; below that, whatever bit 18 of the
        /// PERF_CAPABILITIES value copied into `intel_cap` holds.
        fn anythread_deprecated(&self) -> bool {
            if self.version() >= 5 {
                self.leaf_0a[2] & (1 << 15) != 0
            } else {
                self.perf_capabilities & PERF_CAP_ANYTHREAD_DEPRECATED != 0
            }
        }
    }

    /// The per-PMU attribute tables a hybrid `intel_pmu_init` case selects.
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    enum HybridAttrs {
        /// Alder Lake / Raptor Lake: `adl_hybrid_events_attrs`,
        /// `adl_hybrid_mem_attrs`, `adl_hybrid_extra_attr[_rtm]`.
        Adl,
        /// Meteor Lake / Arrow Lake U: ADL topdown, `mtl_hybrid_mem_attrs`,
        /// `mtl_hybrid_extra_attr[_rtm]`.
        Mtl,
        /// Lunar Lake / Arrow Lake / Panther Lake / Wildcat Lake / Nova
        /// Lake: `lnl_hybrid_events_attrs` with the MTL mem and extras.
        Lnl,
        /// Arrow Lake H (`hybrid_big_small_tiny`): `arl_h_*` tables.
        ArlH,
    }

    impl HybridAttrs {
        /// The `pmu_type`s of `x86_pmu.hybrid_pmu[]` (`intel_pmu_init_hybrid`).
        fn registered(self) -> u8 {
            match self {
                Self::ArlH => BIG_SMALL_TINY,
                _ => BIG_SMALL,
            }
        }
    }

    /// One `intel_pmu_init` model-switch case, as far as sysfs sees it.
    struct IntelModel {
        /// `pmu_name_str`.
        name: &'static str,
        /// The hybrid attribute tables (`hybrid_group_*`), if any.
        hybrid: Option<HybridAttrs>,
        /// `intel_pmu_ref_cycles_ext` ran (`intel_pmu_init_glc` / `_grt`).
        ref_cycles_ext: bool,
        /// `intel_perfmon_event_map[STALLED_CYCLES_FRONTEND/BACKEND]`.
        stalled: [u64; 2],
        /// `x86_add_quirk(intel_nehalem_quirk)`.
        nehalem_quirk: bool,
    }

    impl IntelModel {
        /// `icl_td_events_attrs`, `glc_td_events_attrs`.
        fn metric_events(&self) -> &'static [(&'static str, &'static str)] {
            static EVENTS: [(&str, &str); 9] = [
                ("slots", "event=0x00,umask=0x4"),
                ("topdown-retiring", "event=0x00,umask=0x80"),
                ("topdown-bad-spec", "event=0x00,umask=0x81"),
                ("topdown-fe-bound", "event=0x00,umask=0x82"),
                ("topdown-be-bound", "event=0x00,umask=0x83"),
                ("topdown-heavy-ops", "event=0x00,umask=0x84"),
                ("topdown-br-mispredict", "event=0x00,umask=0x85"),
                ("topdown-fetch-lat", "event=0x00,umask=0x86"),
                ("topdown-mem-bound", "event=0x00,umask=0x87"),
            ];
            match self.name {
                "icelake" => &EVENTS[..5],
                "sapphire_rapids" | "granite_rapids" => &EVENTS,
                _ => &[],
            }
        }
    }

    /// The `intel_pmu_init` model switch (`boot_cpu_data.x86_vfm`).
    fn intel_model(family: u16, model: u16, version: u32) -> IntelModel {
        /// X86_CONFIG(.event=0x0e, .umask=0x01, .inv=1, .cmask=1).
        const UOPS_ISSUED_STALLS: u64 = 0x0180_010e;
        /// X86_CONFIG(.event=0xb1, .umask=0x3f, .inv=1, .cmask=1).
        const UOPS_EXECUTED_STALLS: u64 = 0x0180_3fb1;
        /// X86_CONFIG(.event=0xb1, .umask=0x01, .inv=1, .cmask=1).
        const UOPS_DISPATCHED_STALLS: u64 = 0x0180_01b1;
        let plain = |name| IntelModel {
            name,
            hybrid: None,
            ref_cycles_ext: false,
            stalled: [0, 0],
            nehalem_quirk: false,
        };
        let glc = |name| IntelModel {
            ref_cycles_ext: true,
            ..plain(name)
        };
        let hybrid = |name, attrs| IntelModel {
            hybrid: Some(attrs),
            ..glc(name)
        };
        let stalls = |name, stalled| IntelModel {
            stalled,
            ..plain(name)
        };
        match (family, model) {
            (6, 0x0e) => plain("core"),
            (6, 0x0f | 0x16 | 0x17 | 0x1d) => plain("core2"),
            (6, 0x1e | 0x1a | 0x2e) => IntelModel {
                nehalem_quirk: true,
                ..stalls("nehalem", [UOPS_ISSUED_STALLS, UOPS_EXECUTED_STALLS])
            },
            (6, 0x1c | 0x26 | 0x36 | 0x27 | 0x35) => plain("bonnell"),
            (6, 0x37 | 0x4d | 0x4a | 0x4c | 0x75 | 0x5a) => plain("silvermont"),
            (6, 0x5c | 0x5f) => plain("goldmont"),
            (6, 0x7a) => plain("goldmont_plus"),
            (6, 0x86 | 0x96 | 0x9c) => plain("Tremont"),
            (6, 0xbe) => glc("gracemont"),
            (6, 0xb6 | 0xaf) => glc("crestmont"),
            (6, 0xdd) => glc("darkmont"),
            (6, 0x25 | 0x2c | 0x2f) => {
                stalls("westmere", [UOPS_ISSUED_STALLS, UOPS_EXECUTED_STALLS])
            }
            (6, 0x2a | 0x2d) => stalls("sandybridge", [UOPS_ISSUED_STALLS, UOPS_DISPATCHED_STALLS]),
            (6, 0x3a | 0x3e) => stalls("ivybridge", [UOPS_ISSUED_STALLS, 0]),
            (6, 0x3c | 0x3f | 0x45 | 0x46) => plain("haswell"),
            (6, 0x3d | 0x56 | 0x47 | 0x4f) => plain("broadwell"),
            (6, 0x57 | 0x85) => plain("knights-landing"),
            (6, 0x55 | 0x4e | 0x5e | 0x8e | 0x9e | 0xa6 | 0xa5) => plain("skylake"),
            (6, 0x6a | 0x6c | 0x7e | 0x7d | 0x8c | 0x8d | 0xa7) => plain("icelake"),
            (6, 0x8f | 0xcf) => glc("sapphire_rapids"),
            (6, 0xad | 0xae) => glc("granite_rapids"),
            (19, 0x01) => glc("panthercove"),
            (6, 0x97 | 0x9a | 0xb7 | 0xba | 0xbf) => hybrid("alderlake_hybrid", HybridAttrs::Adl),
            (6, 0xac | 0xaa | 0xb5) => hybrid("meteorlake_hybrid", HybridAttrs::Mtl),
            (6, 0xcc | 0xd5) => hybrid("pantherlake_hybrid", HybridAttrs::Lnl),
            (6, 0xbd | 0xc6) => hybrid("lunarlake_hybrid", HybridAttrs::Lnl),
            (6, 0xc5) => hybrid("arrowlake_h_hybrid", HybridAttrs::ArlH),
            (18, 0x01 | 0x03) => hybrid("novalake_hybrid", HybridAttrs::Lnl),
            _ => plain(match version {
                1 => "generic_arch_v1",
                2..=4 => "generic_arch_v2+",
                _ => "generic_arch_v5+",
            }),
        }
    }

    /// `intel_pmu_broken_perf_cap`: Meteor Lake always clears Perf Metric.
    fn broken_perf_cap(family: u16, model: u16) -> bool {
        matches!((family, model), (6, 0xac | 0xaa))
    }

    /// `events_attr` names, in `enum perf_hw_id` order.
    const GENERIC_EVENTS: [&str; 10] = [
        "cpu-cycles",
        "instructions",
        "cache-references",
        "cache-misses",
        "branch-instructions",
        "branch-misses",
        "bus-cycles",
        "stalled-cycles-frontend",
        "stalled-cycles-backend",
        "ref-cycles",
    ];

    /// `intel_perfmon_event_map` once `intel_pmu_init` and the quirks
    /// `init_hw_perf_events` runs have edited it: `intel_pmu_ref_cycles_ext`,
    /// the model's stalled-cycles events, `intel_nehalem_quirk`, and last
    /// `intel_arch_events_quirk`, which zeroes every event CPUID 0xA EBX
    /// marks unavailable (`intel_arch_events_map` bit order).
    fn event_map(ident: &X86PmuIdent, model: &IntelModel) -> [u64; 10] {
        let mut map = [
            0x003c, 0x00c0, 0x4f2e, 0x412e, 0x00c4, 0x00c5, 0x013c, 0, 0, 0x0300,
        ];
        let mut events_mask = ident.leaf_0a[1];
        [map[7], map[8]] = model.stalled;
        // intel_pmu_ref_cycles_ext: fixed counter 2 (ref cycles) is
        // enumerated, so ref-cycles uses its 0x013c encoding.
        if model.ref_cycles_ext && events_mask & (1 << 2) == 0 {
            map[9] = 0x013c;
        }
        // intel_nehalem_quirk: erratum AAJ80 (no_branch_misses_retired).
        if model.nehalem_quirk && events_mask & (1 << 6) != 0 {
            map[5] = 0x7f89;
            events_mask &= !(1 << 6);
        }
        // intel_arch_events_map: cycles, instructions, bus cycles, cache
        // references, cache misses, branch instructions, branch misses.
        for (bit, id) in [0usize, 1, 6, 2, 3, 4, 5].into_iter().enumerate() {
            if events_mask & (1 << bit) != 0 {
                map[id] = 0;
            }
        }
        map
    }

    /// `x86_event_sysfs_show`, with the event number `event` of `config`.
    fn x86_event_sysfs_show(config: u64, event: u64) -> String {
        let mut out = format!("event=0x{event:02x}");
        let umask = (config >> 8) & 0xff;
        let cmask = (config >> 24) & 0xff;
        if umask != 0 {
            out.push_str(&format!(",umask=0x{umask:02x}"));
        }
        for (bit, name) in [(18, ",edge"), (19, ",pc"), (21, ",any"), (23, ",inv")] {
            if config & (1 << bit) != 0 {
                out.push_str(name);
            }
        }
        if cmask != 0 {
            out.push_str(&format!(",cmask=0x{cmask:02x}"));
        }
        out.push('\n');
        out
    }

    /// `EVENT_ATTR_STR_HYBRID`: one encoding per PMU in `pmu_type`, in
    /// hybrid-PMU index order, separated by `;`.
    struct HybridEvent {
        name: &'static str,
        event_str: &'static str,
        pmu_type: u8,
    }

    const fn hybrid_event(
        name: &'static str,
        event_str: &'static str,
        pmu_type: u8,
    ) -> HybridEvent {
        HybridEvent {
            name,
            event_str,
            pmu_type,
        }
    }

    const SLOTS_ADL: HybridEvent = hybrid_event("slots", "event=0x00,umask=0x4", BIG);
    const TD_RETIRING_ADL: HybridEvent = hybrid_event(
        "topdown-retiring",
        "event=0xc2,umask=0x0;event=0x00,umask=0x80",
        BIG_SMALL,
    );
    const TD_BAD_SPEC_ADL: HybridEvent = hybrid_event(
        "topdown-bad-spec",
        "event=0x73,umask=0x0;event=0x00,umask=0x81",
        BIG_SMALL,
    );
    const TD_FE_BOUND_ADL: HybridEvent = hybrid_event(
        "topdown-fe-bound",
        "event=0x71,umask=0x0;event=0x00,umask=0x82",
        BIG_SMALL,
    );
    const TD_BE_BOUND_ADL: HybridEvent = hybrid_event(
        "topdown-be-bound",
        "event=0x74,umask=0x0;event=0x00,umask=0x83",
        BIG_SMALL,
    );
    const TD_HEAVY_OPS_ADL: HybridEvent =
        hybrid_event("topdown-heavy-ops", "event=0x00,umask=0x84", BIG);
    const TD_BR_MIS_ADL: HybridEvent =
        hybrid_event("topdown-br-mispredict", "event=0x00,umask=0x85", BIG);
    const TD_FETCH_LAT_ADL: HybridEvent =
        hybrid_event("topdown-fetch-lat", "event=0x00,umask=0x86", BIG);
    const TD_MEM_BOUND_ADL: HybridEvent =
        hybrid_event("topdown-mem-bound", "event=0x00,umask=0x87", BIG);

    /// `adl_hybrid_events_attrs`.
    static ADL_HYBRID_EVENTS: [HybridEvent; 9] = [
        SLOTS_ADL,
        TD_RETIRING_ADL,
        TD_BAD_SPEC_ADL,
        TD_FE_BOUND_ADL,
        TD_BE_BOUND_ADL,
        TD_HEAVY_OPS_ADL,
        TD_BR_MIS_ADL,
        TD_FETCH_LAT_ADL,
        TD_MEM_BOUND_ADL,
    ];

    /// `lnl_hybrid_events_attrs`.
    static LNL_HYBRID_EVENTS: [HybridEvent; 9] = [
        SLOTS_ADL,
        hybrid_event(
            "topdown-retiring",
            "event=0xc2,umask=0x02;event=0x00,umask=0x80",
            BIG_SMALL,
        ),
        TD_BAD_SPEC_ADL,
        hybrid_event(
            "topdown-fe-bound",
            "event=0x9c,umask=0x01;event=0x00,umask=0x82",
            BIG_SMALL,
        ),
        hybrid_event(
            "topdown-be-bound",
            "event=0xa4,umask=0x02;event=0x00,umask=0x83",
            BIG_SMALL,
        ),
        TD_HEAVY_OPS_ADL,
        TD_BR_MIS_ADL,
        TD_FETCH_LAT_ADL,
        TD_MEM_BOUND_ADL,
    ];

    /// `arl_h_hybrid_events_attrs`.
    static ARL_H_HYBRID_EVENTS: [HybridEvent; 9] = [
        SLOTS_ADL,
        hybrid_event(
            "topdown-retiring",
            "event=0xc2,umask=0x02;event=0x00,umask=0x80;event=0xc2,umask=0x0",
            BIG_SMALL_TINY,
        ),
        hybrid_event(
            "topdown-bad-spec",
            "event=0x73,umask=0x0;event=0x00,umask=0x81;event=0x73,umask=0x0",
            BIG_SMALL_TINY,
        ),
        hybrid_event(
            "topdown-fe-bound",
            "event=0x9c,umask=0x01;event=0x00,umask=0x82;event=0x71,umask=0x0",
            BIG_SMALL_TINY,
        ),
        hybrid_event(
            "topdown-be-bound",
            "event=0xa4,umask=0x02;event=0x00,umask=0x83;event=0x74,umask=0x0",
            BIG_SMALL_TINY,
        ),
        TD_HEAVY_OPS_ADL,
        TD_BR_MIS_ADL,
        TD_FETCH_LAT_ADL,
        TD_MEM_BOUND_ADL,
    ];

    const MEM_LD_ADL: HybridEvent = hybrid_event(
        "mem-loads",
        "event=0xd0,umask=0x5,ldlat=3;event=0xcd,umask=0x1,ldlat=3",
        BIG_SMALL,
    );
    const MEM_ST_ADL: HybridEvent = hybrid_event(
        "mem-stores",
        "event=0xd0,umask=0x6;event=0xcd,umask=0x2",
        BIG_SMALL,
    );

    /// `adl_hybrid_mem_attrs`.
    static ADL_HYBRID_MEM: [HybridEvent; 3] = [
        MEM_LD_ADL,
        MEM_ST_ADL,
        hybrid_event("mem-loads-aux", "event=0x03,umask=0x82", BIG),
    ];

    /// `mtl_hybrid_mem_attrs`.
    static MTL_HYBRID_MEM: [HybridEvent; 2] = [MEM_LD_ADL, MEM_ST_ADL];

    /// `arl_h_hybrid_mem_attrs`.
    static ARL_H_HYBRID_MEM: [HybridEvent; 2] = [
        hybrid_event(
            "mem-loads",
            "event=0xd0,umask=0x5,ldlat=3;event=0xcd,umask=0x1,ldlat=3;event=0xd0,umask=0x5,ldlat=3",
            BIG_SMALL_TINY,
        ),
        hybrid_event(
            "mem-stores",
            "event=0xd0,umask=0x6;event=0xcd,umask=0x2;event=0xd0,umask=0x6",
            BIG_SMALL_TINY,
        ),
    ];

    /// `adl_hybrid_tsx_attrs` (every hybrid case uses it).
    static ADL_HYBRID_TSX: [HybridEvent; 8] = [
        hybrid_event("tx-start", "event=0xc9,umask=0x1", BIG),
        hybrid_event("tx-abort", "event=0xc9,umask=0x4", BIG),
        hybrid_event("tx-commit", "event=0xc9,umask=0x2", BIG),
        hybrid_event("tx-capacity-read", "event=0x54,umask=0x80", BIG),
        hybrid_event("tx-capacity-write", "event=0x54,umask=0x2", BIG),
        hybrid_event("tx-conflict", "event=0x54,umask=0x1", BIG),
        hybrid_event("cycles-t", "event=0x3c,in_tx=1", BIG),
        hybrid_event("cycles-ct", "event=0x3c,in_tx=1,in_tx_cp=1", BIG),
    ];

    impl HybridAttrs {
        /// `td_attr` (`hybrid_group_events_td`).
        fn td(self) -> &'static [HybridEvent] {
            match self {
                Self::Adl | Self::Mtl => &ADL_HYBRID_EVENTS,
                Self::Lnl => &LNL_HYBRID_EVENTS,
                Self::ArlH => &ARL_H_HYBRID_EVENTS,
            }
        }

        /// `mem_attr` (`hybrid_group_events_mem`).
        fn mem(self) -> &'static [HybridEvent] {
            match self {
                Self::Adl => &ADL_HYBRID_MEM,
                Self::Mtl | Self::Lnl => &MTL_HYBRID_MEM,
                Self::ArlH => &ARL_H_HYBRID_MEM,
            }
        }

        /// `extra_attr` (`hybrid_group_format_extra`): the `adl_` or `mtl_`
        /// `hybrid_extra_attr`, with the `_rtm` variant's `in_tx` /
        /// `in_tx_cp` when the boot CPU has RTM.
        fn extra_formats(self, rtm: bool) -> impl Iterator<Item = HybridFormat> {
            let rtm_formats = [
                HybridFormat("in_tx", "config:32\n", BIG),
                HybridFormat("in_tx_cp", "config:33\n", BIG),
            ];
            let formats = [
                HybridFormat("offcore_rsp", "config1:0-63\n", BIG_SMALL_TINY),
                HybridFormat("ldlat", "config1:0-15\n", BIG_SMALL_TINY),
                HybridFormat("frontend", "config1:0-23\n", BIG),
            ];
            let snoop = HybridFormat("snoop_rsp", "config1:0-63\n", SMALL_TINY);
            rtm_formats
                .into_iter()
                .filter(move |_| rtm)
                .chain(formats)
                .chain(core::iter::once(snoop).filter(move |_| self != Self::Adl))
        }
    }

    /// `FORMAT_ATTR_HYBRID`: name, `PMU_FORMAT_ATTR` text, `pmu_type`.
    struct HybridFormat(&'static str, &'static str, u8);

    /// `events_hybrid_sysfs_show` for the PMU whose `pmu_type` is `this`.
    ///
    /// The encoding of a PMU other than the last one listed is copied with
    /// `snprintf(page, next_str - str + 1, ...)`, whose return value — the
    /// length sysfs reports — is the length of the whole remaining string;
    /// `sysfs_kf_seq_show` zeroed the page, so the read is the encoding
    /// followed by NUL bytes up to that length. The returned string keeps
    /// those NULs.
    fn events_hybrid_sysfs_show(attr: &HybridEvent, registered: u8, this: u8) -> String {
        if attr.pmu_type.count_ones() == 1 {
            return attr.event_str.to_string();
        }
        let mut rest = attr.event_str;
        for index in 0..3 {
            let pmu_type = 1u8 << index;
            if registered & pmu_type == 0 || attr.pmu_type & pmu_type == 0 {
                continue;
            }
            if pmu_type & this != 0 {
                return match rest.find(';') {
                    Some(end) => {
                        let mut out = String::from(&rest[..end]);
                        out.extend(core::iter::repeat_n('\0', rest.len() - end));
                        out
                    }
                    None => rest.to_string(),
                };
            }
            rest = rest.split_once(';').map_or("", |(_, next)| next);
        }
        String::new()
    }

    /// The `hybrid_pmu_type` of a core PMU.
    fn hybrid_type(pmu: CorePmu) -> u8 {
        match pmu {
            CorePmu::Core => BIG,
            CorePmu::Atom => SMALL,
            CorePmu::Cpu => 0,
        }
    }

    /// The per-PMU state the visibility callbacks read.
    struct PmuCaps {
        /// `hybrid(pmu, config_mask)`.
        config_mask: u64,
        /// `hybrid(pmu, intel_cap)`.
        intel_cap: u64,
        /// `intel_pmu_has_acr`.
        acr: bool,
    }

    /// `intel_pmu_init_hybrid` copies the boot CPU's PERF_CAPABILITIES to
    /// each hybrid PMU and forces `perf_metrics` (1 on the big core, 0 on
    /// the others); `update_pmu_cap` then applies CPUID 0x23 — on the boot
    /// CPU for a non-hybrid part, on the first CPU of each type for a hybrid
    /// one (`init_hybrid_pmu`), re-reading PERF_CAPABILITIES there unless
    /// `intel_pmu_broken_perf_cap`. Only the CPU `ident` was sampled on is
    /// observable here, so a hybrid PMU of another core type keeps the
    /// `intel_pmu_init_hybrid` values.
    fn pmu_caps(ident: &X86PmuIdent, topo: &Topology, pmu: CorePmu) -> PmuCaps {
        let mut intel_cap = ident.perf_capabilities;
        match pmu {
            CorePmu::Core => intel_cap |= PERF_CAP_PERF_METRICS,
            CorePmu::Atom => intel_cap &= !PERF_CAP_PERF_METRICS,
            CorePmu::Cpu => {}
        }
        let mut caps = PmuCaps {
            config_mask: X86_RAW_EVENT_MASK,
            intel_cap,
            acr: false,
        };
        let updated_here = !topo.hybrid || topo.pmu_of_cpu(ident.cpu) == Some(pmu);
        if let (Some(ext), true) = (ident.perfmon_ext, updated_here) {
            if ext.ebx & (1 << 0) != 0 {
                caps.config_mask |= ARCH_PERFMON_EVENTSEL_UMASK2;
            }
            if ext.ebx & (1 << 1) != 0 {
                caps.config_mask |= ARCH_PERFMON_EVENTSEL_EQ;
            }
            caps.acr = ext.acr;
            if topo.hybrid && !broken_perf_cap(ident.family, ident.model) {
                caps.intel_cap = ident.perf_capabilities;
            }
        }
        caps
    }

    fn add_text(dir: &Kobject, name: &'static str, text: String) {
        kobject_add_attr(dir, name, move || text.clone());
    }

    /// Replace the core-PMU devices under `devices` with the ones Linux
    /// registers for `ident` and the topology `topology` returns.
    ///
    /// `topology` is called once now for the device set and attribute
    /// visibility, and again on every read of a hybrid PMU's `cpus`.
    pub(crate) fn populate_core_pmus<T>(devices: &Arc<Kobject>, ident: &X86PmuIdent, topology: T)
    where
        T: Fn() -> Topology + Clone + Send + Sync + 'static,
    {
        for name in ["cpu", "cpu_core", "cpu_atom"] {
            devices.remove_child(name);
        }
        if !ident.intel {
            populate_amd_cpu(devices, ident);
            return;
        }
        if !ident.has_intel_pmu() {
            // init_hw_perf_events: "no PMU driver, software events only".
            return;
        }
        let topo = topology();
        let model = intel_model(ident.family, ident.model, ident.version());
        let events = event_map(ident, &model);
        for &pmu in topo.pmus() {
            let dir = get_or_create_child(devices, pmu.name());
            add_text(&dir, "type", format!("{}\n", pmu.type_id()));
            if topo.hybrid {
                // intel_hybrid_get_attr_cpus: cpumap_print_to_pagebuf(true, ..).
                let topology = topology.clone();
                kobject_add_attr(&dir, "cpus", move || {
                    cpu_list(&topology().cpus_of(pmu), smp::cpu_id_bound())
                });
            }
            add_rdpmc(&dir);
            let caps = pmu_caps(ident, &topo, pmu);
            populate_formats(&dir, ident, &topo, &model, pmu, &caps);
            populate_events(&dir, ident, &topo, &model, pmu, &caps, &events);
            let caps_dir = get_or_create_child(&dir, "caps");
            // max_precise_show: x86_pmu_max_precise is 0 while
            // `pebs_active` is clear, and NARF never allocates PEBS buffers
            // (perf_event_open rejects precise_ip).
            add_text(&caps_dir, "max_precise", "0\n".to_string());
            // group_caps_gen: DEVICE_STRING_ATTR_RO(pmu_name) → "%s\n".
            add_text(&caps_dir, "pmu_name", format!("{}\n", model.name));
            // group_caps_lbr `branches` is hidden: lbr_is_visible needs
            // x86_pmu.lbr_nr, and NARF has no LBR call-stack support.
        }
    }

    /// `format/`: `x86_pmu.format_attrs`, then the `attr_update` groups
    /// `group_format_evtsel_ext`, `group_format_acr` and (hybrid)
    /// `hybrid_group_format_extra`.
    fn populate_formats(
        dir: &Arc<Kobject>,
        ident: &X86PmuIdent,
        topo: &Topology,
        model: &IntelModel,
        pmu: CorePmu,
        caps: &PmuCaps,
    ) {
        let format = get_or_create_child(dir, "format");
        // core_pmu (version 1) and an AnyThread-deprecated PMU use
        // intel_arch_formats_attr; intel_pmu uses intel_arch3_formats_attr,
        // which adds `any`.
        let any = ident.version() >= 2 && !ident.anythread_deprecated();
        for (name, text) in [
            ("event", "config:0-7\n"),
            ("edge", "config:18\n"),
            ("pc", "config:19\n"),
            ("inv", "config:23\n"),
            ("cmask", "config:24-31\n"),
        ] {
            add_text(&format, name, text.to_string());
        }
        if any {
            add_text(&format, "any", "config:21\n".to_string());
        }
        // evtsel_ext_is_visible always shows umask2_show's `umask`, which
        // falls back to the plain field without ARCH_PERFMON_EVENTSEL_UMASK2.
        let umask =
            if caps.config_mask & ARCH_PERFMON_EVENTSEL_UMASK2 == ARCH_PERFMON_EVENTSEL_UMASK2 {
                "config:8-15,40-47\n"
            } else {
                "config:8-15\n"
            };
        add_text(&format, "umask", umask.to_string());
        if caps.config_mask & ARCH_PERFMON_EVENTSEL_EQ != 0 {
            add_text(&format, "eq", "config:36\n".to_string());
        }
        if caps.intel_cap & PERF_CAP_RDPMC_METRICS_CLEAR != 0 {
            add_text(&format, "metrics_clear", "config1:0\n".to_string());
        }
        // acr_is_visible.
        if caps.acr {
            add_text(&format, "acr_mask", "config2:0-63\n".to_string());
        }
        // hybrid_format_is_visible: the PMU has a CPU and the attr is its.
        if let (Some(attrs), true) = (model.hybrid, !topo.cpus_of(pmu).is_empty()) {
            for HybridFormat(name, text, pmu_type) in attrs.extra_formats(ident.rtm) {
                if pmu_type & hybrid_type(pmu) != 0 {
                    add_text(&format, name, text.to_string());
                }
            }
        }
    }

    /// `events/`: `x86_pmu_events_group` (`events_sysfs_show`, hidden by
    /// `is_visible` when the event map has 0), then on a hybrid part
    /// `hybrid_group_events_td`, `_mem` and `_tsx`.
    #[allow(clippy::too_many_arguments)]
    fn populate_events(
        dir: &Arc<Kobject>,
        ident: &X86PmuIdent,
        topo: &Topology,
        model: &IntelModel,
        pmu: CorePmu,
        caps: &PmuCaps,
        events: &[u64; 10],
    ) {
        let events_dir = get_or_create_child(dir, "events");
        for (name, &config) in GENERIC_EVENTS.into_iter().zip(events.iter()) {
            if config != 0 {
                // intel_event_sysfs_show
                add_text(
                    &events_dir,
                    name,
                    x86_event_sysfs_show(config, config & 0xff),
                );
            }
        }
        // group_events_td, for the models with PERF_METRICS (td_is_visible).
        if !topo.hybrid && caps.intel_cap & PERF_CAP_PERF_METRICS != 0 {
            for &(name, text) in model.metric_events() {
                add_text(&events_dir, name, format!("{text}\n"));
            }
        }
        let Some(attrs) = model.hybrid.filter(|_| topo.hybrid) else {
            return;
        };
        let this = hybrid_type(pmu);
        let registered = attrs.registered();
        let mine = |attr: &HybridEvent| attr.pmu_type & this != 0;
        // hybrid_td_is_visible: only the big core's perf metrics gate it.
        let td_visible = pmu != CorePmu::Core || caps.intel_cap & PERF_CAP_PERF_METRICS != 0;
        // hybrid_tsx_is_visible: the PMU's first CPU has RTM.
        let tsx_visible = !topo.cpus_of(pmu).is_empty() && ident.rtm;
        let td = attrs.td().iter().filter(|_| td_visible);
        let mem = attrs.mem().iter();
        let tsx = ADL_HYBRID_TSX.iter().filter(|_| tsx_visible);
        for attr in td.chain(mem).chain(tsx).filter(|attr| mine(attr)) {
            add_text(
                &events_dir,
                attr.name,
                events_hybrid_sysfs_show(attr, registered, this),
            );
        }
    }

    /// The `cpu` PMU of an AMD CPU: `amd_format_attr`, `amd_event_map`'s events
    /// as `amd_event_sysfs_show` prints them, and `amd_attr_update`.
    fn populate_amd_cpu(devices: &Arc<Kobject>, ident: &X86PmuIdent) {
        use narf_arch::x86_64::pmu_events::{resolve_hardware_on, PmuModel};
        let cpu = get_or_create_child(devices, "cpu");
        add_text(&cpu, "type", "4\n".to_string());
        add_rdpmc(&cpu);
        let format = get_or_create_child(&cpu, "format");
        for (name, text) in [
            ("event", "config:0-7,32-35\n"),
            ("umask", "config:8-15\n"),
            ("edge", "config:18\n"),
            ("inv", "config:23\n"),
            ("cmask", "config:24-31\n"),
        ] {
            add_text(&format, name, text.to_string());
        }
        let events = get_or_create_child(&cpu, "events");
        let model = PmuModel {
            amd: true,
            family: ident.family as u8,
            model: ident.model as u8,
            version: 0,
            events_maskl: 0,
            perf_metrics: false,
        };
        for (id, name) in (0u64..).zip(GENERIC_EVENTS) {
            if let Ok(event) = resolve_hardware_on(model, CorePmu::Cpu, id) {
                let config = event.evtsel;
                // AMD64_EVENTSEL_EVENT
                let number = (config & 0xff) | ((config >> 24) & 0xf00);
                add_text(&events, name, x86_event_sysfs_show(config, number));
            }
        }
        let caps = get_or_create_child(&cpu, "caps");
        // x86_pmu_max_precise: the CPU's own PMU has no precise events; those
        // are ibs_op's.
        add_text(&caps, "max_precise", "0\n".to_string());
        if ident.branches != 0 {
            add_text(&caps, "branches", format!("{}\n", ident.branches));
        }
    }
}

// ── Desktop/laptop device classes (LED / power_supply / thermal / hwmon) ──
//
// These four classes expose the static, plausible values a real laptop would
// report so that udev, upower, lm-sensors and GNOME/KDE can enumerate them.
// NARF is a VM with no real hardware, so the values are fixed (no live
// accounting subsystem). Each device carries a writable `uevent` attr so that
// `udevadm trigger --action=add` (coldplug) broadcasts an ADD netlink event —
// mirroring the input class, where every kobject's uevent attr is writable
// (Linux `uevent_store`, drivers/base/core.c). A weak ref in the store closure
// avoids a closure↔kobject refcount cycle.

/// Attach a writable `uevent` attr to `kobj` whose show-fn returns `text` and
/// whose store-fn re-broadcasts the device's uevent (coldplug trigger). The
/// weak upgrade breaks the closure↔kobject Arc cycle.
fn add_writable_uevent(kobj: &Arc<Kobject>, text: String) {
    let weak = Arc::downgrade(kobj);
    kobject_add_writable_attr(
        kobj,
        "uevent",
        move || text.clone(),
        move |data: &[u8]| {
            if let Some(k) = weak.upgrade() {
                kobject_emit_uevent_from_write(&k, data);
            }
            Ok(())
        },
    );
}

/// Populate `/sys/class/leds/<name>/` with `brightness` (rw),
/// `max_brightness` (ro) and `trigger` (rw).
///
/// Registers `input0::capslock` and `platform::kbd_backlight`. Brightness and
/// trigger writes are accepted and stored in-memory (a real sysfs write returns
/// the byte count). Linux ref: `led_class_attrs` (drivers/leds/led-class.c),
/// Documentation/ABI/testing/sysfs-class-led.
pub fn populate_leds() {
    let class = class_register("leds");
    for (name, max) in [
        ("input0::capslock", 1u32),
        ("platform::kbd_backlight", 255u32),
    ] {
        let kobj = class_device_register(class.clone(), name);

        // brightness (rw) — starts at 0, clamped to max_brightness on write.
        {
            let cur = Arc::new(AtomicUsize::new(0));
            let show = cur.clone();
            let store = cur.clone();
            kobject_add_writable_attr(
                &kobj,
                "brightness",
                move || format!("{}\n", show.load(Ordering::Acquire)),
                move |data: &[u8]| {
                    let s = core::str::from_utf8(data)
                        .map_err(|_| crate::FsError::InvalidData)?
                        .trim();
                    let v: usize = s.parse().map_err(|_| crate::FsError::InvalidData)?;
                    store.store(v.min(max as usize), Ordering::Release);
                    Ok(())
                },
            );
        }

        // max_brightness (ro).
        kobject_add_attr(&kobj, "max_brightness", move || format!("{}\n", max));

        // trigger (rw) — a real kernel lists available triggers with the active
        // one in [brackets]; we accept any write and store the trimmed verb.
        {
            let cur: Arc<IrqSafeSpinLock<String>> =
                Arc::new(IrqSafeSpinLock::new("none".to_string()));
            let show = cur.clone();
            let store = cur.clone();
            kobject_add_writable_attr(
                &kobj,
                "trigger",
                move || format!("{}\n", *show.lock()),
                move |data: &[u8]| {
                    let s = core::str::from_utf8(data)
                        .map_err(|_| crate::FsError::InvalidData)?
                        .trim();
                    *store.lock() = s.to_string();
                    Ok(())
                },
            );
        }

        add_writable_uevent(&kobj, format!("DEVNAME=leds/{}\n", name));
    }
}

/// Create the power-supply class. Real power drivers publish enumerated
/// supplies; a VM or a machine without a battery must not acquire a fake BAT0.
/// Refresh leaves existing driver-owned attributes and uevents intact.
pub fn populate_power_supply() {
    class_register("power_supply");
}

/// Create the thermal class; the power subsystem publishes real thermal
/// zones and cooling devices. Refresh must not replace their live attributes.
pub fn populate_thermal() {
    class_register("thermal");
}

/// Create the hwmon class; sensor drivers publish devices through the hwmon
/// bridge. No device is preferable to a fabricated CPU temperature.
pub fn populate_hwmon() {
    class_register("hwmon");
}

/// Populate `/sys/class/rtc/rtc0/` — the real-time clock class node.
///
/// Attrs udev / util-linux (`hwclock`) / systemd-timesyncd read:
/// `name`, `date`, `time`, `since_epoch`, `hctosys`, `dev`, plus a
/// writable `uevent`. Also links `/sys/dev/char/254:0` → the class dir
/// (udev's by-devnum lookup). The backing char device is `/dev/rtc0`
/// (`crate::devfs_rtc::DevRtc`).
///
/// Linux ref: `drivers/rtc/sysfs.c` (`rtc_attr_group`) +
/// `drivers/rtc/class.c::rtc_device_register`.
pub fn populate_rtc_class() {
    use crate::devfs_rtc::{RTC_MAJOR, RTC_MINOR};

    let root = get_root();
    let class_rtc = class_register("rtc");
    let rtc0 = class_device_register(class_rtc, "rtc0");

    // Static identity. util-linux keys `/dev/rtc0` off this class dir.
    // `name`, `max_user_freq` and `wakealarm` come from the RTC class core.
    crate::rtc_class::add_sysfs_attrs(&rtc0);
    let dev = format!("{}:{}\n", RTC_MAJOR, RTC_MINOR);
    kobject_add_attr(&rtc0, "dev", move || dev.clone());
    // `hctosys_show`: 1 once rtc0's driver set the system clock from it.
    kobject_add_attr(&rtc0, "hctosys", || {
        narf_time::hctosys::hctosys_show("rtc0").into()
    });

    // Live time attrs — recomputed on every read from the wall clock.
    kobject_add_attr(
        &rtc0,
        "since_epoch",
        crate::devfs_rtc::sysfs_since_epoch_string,
    );
    kobject_add_attr(&rtc0, "date", crate::devfs_rtc::sysfs_date_string);
    kobject_add_attr(&rtc0, "time", crate::devfs_rtc::sysfs_time_string);

    // Writable `uevent` (mirrors Linux `uevent_store`): `udevadm trigger`
    // writes "add"/"change" here → the kernel broadcasts a netlink uevent
    // carrying MAJOR/MINOR/DEVNAME so udevd creates /dev/rtc0. Weak ref
    // avoids a closure↔kobject refcount cycle.
    let uevent = format!("MAJOR={}\nMINOR={}\nDEVNAME=rtc0\n", RTC_MAJOR, RTC_MINOR);
    let weak = alloc::sync::Arc::downgrade(&rtc0);
    kobject_add_writable_attr(
        &rtc0,
        "uevent",
        move || uevent.clone(),
        move |data: &[u8]| {
            if let Some(k) = weak.upgrade() {
                kobject_emit_uevent_from_write(&k, data);
            }
            Ok(())
        },
    );
    rtc0.add_symlink("subsystem", "../../class/rtc");

    // /sys/dev/char/254:0 → the canonical class dir (udev by-devnum).
    let dev_dir = get_or_create_child(&root, "dev");
    let dev_char = get_or_create_child(&dev_dir, "char");
    let _dev_block = get_or_create_child(&dev_dir, "block");
    dev_char.add_symlink(
        format!("{}:{}", RTC_MAJOR, RTC_MINOR),
        "../../class/rtc/rtc0",
    );

    // Broadcast the initial ADD so a listening udevd creates /dev/rtc0.
    kobject_emit_uevent(&rtc0, crate::uevent::UeventAction::Add);
}

/// The platform device an RTC driver bound for rtc0 (`rtc->dev.parent`), which
/// `rtc0/device` links to. `name` is both its `dev_name` and its driver's name.
pub fn add_rtc_device(name: &'static str) {
    let platform = get_or_create_child(&get_or_create_child(&get_root(), "devices"), "platform");
    let device = get_or_create_child(&platform, name);
    let path = format!("devices/platform/{name}");
    class_device_register(class_register("rtc"), "rtc0")
        .add_symlink("device", format!("../../../{path}"));
    platform_device_add(&device, &path, name, name, &format!("platform:{name}"));
}

/// The platform device of a fixed ACPI button (`LNXPWRBN:00`, `LNXSLPBN:00`),
/// which has no namespace object ([`acpi_bus::acpi_platform_device`] is for the
/// buttons that have one). `name` is its `dev_name`, `hid` its id.
pub fn add_acpi_fixed_button(name: &'static str, hid: &str) {
    let platform = get_or_create_child(&get_or_create_child(&get_root(), "devices"), "platform");
    platform_device_add(
        &get_or_create_child(&platform, name),
        &format!("devices/platform/{name}"),
        name,
        "acpi-button",
        &format!("acpi:{hid}:"),
    );
}

/// `serio_add_port` for a port of the i8042 controller (`serio0`, `serio1`):
/// the controller's platform device, the port below it and on the `serio` bus.
///
/// LINUX-GAP: no `id/`, `drvctl` or `bind_mode`, and no driver links.
pub fn add_serio_port(name: &'static str, description: &'static str) {
    let root = get_root();
    let platform = get_or_create_child(&get_or_create_child(&root, "devices"), "platform");
    let controller = get_or_create_child(&platform, "i8042");
    let port = get_or_create_child(&controller, name);
    kobject_add_attr(&port, "description", move || format!("{description}\n"));
    pm_wakeup_attr_group(&port, narf_bus::wakeup::WakeupDevice::Platform(name), true);
    let bus = get_or_create_child(&root, "bus");
    get_or_create_child(&get_or_create_child(&bus, "platform"), "devices")
        .add_symlink("i8042", "../../../devices/platform/i8042");
    get_or_create_child(&get_or_create_child(&bus, "serio"), "devices")
        .add_symlink(name, format!("../../../devices/platform/i8042/{name}"));
    port.add_symlink("subsystem", "../../../../bus/serio");
}

/// The `alarmtimer` platform device that `alarmtimer_rtc_add_device` makes for
/// rtc0, bound to its driver (`kernel/time/alarmtimer.c`). Linux has it below
/// the RTC's class device, and so does NARF, whose class directories hold the
/// devices. `name` is its `dev_name`.
pub fn add_alarmtimer_device(name: &'static str) {
    let rtc0 = class_device_register(class_register("rtc"), "rtc0");
    let device = get_or_create_child(&rtc0, name);
    platform_device_add(
        &device,
        &format!("class/rtc/rtc0/{name}"),
        name,
        "alarmtimer",
        "platform:alarmtimer",
    );
}

/// `device_add` for a platform device that may wake the system, at `path` below
/// `/sys` and bound to `driver`: its files, and its links to the platform bus and
/// the driver and theirs to it. `name` is its `dev_name`.
fn platform_device_add(
    device: &Arc<Kobject>,
    path: &str,
    name: &'static str,
    driver: &str,
    modalias: &str,
) {
    let modalias = format!("{modalias}\n");
    let uevent = format!("DRIVER={driver}\nMODALIAS={modalias}");
    kobject_add_attr(device, "modalias", move || modalias.clone());
    add_writable_uevent(device, uevent);
    let wakeup = narf_bus::wakeup::WakeupDevice::Platform(name);
    pm_wakeup_attr_group(device, wakeup, true);

    let bus = get_or_create_child(&get_or_create_child(&get_root(), "bus"), "platform");
    get_or_create_child(&bus, "devices").add_symlink(name, format!("../../../{path}"));
    get_or_create_child(&get_or_create_child(&bus, "drivers"), driver)
        .add_symlink(name, format!("../../../../{path}"));
    let up = "../".repeat(path.split('/').count());
    device.add_symlink("subsystem", format!("{up}bus/platform"));
    device.add_symlink("driver", format!("{up}bus/platform/drivers/{driver}"));
    kobject_emit_uevent(device, crate::uevent::UeventAction::Add);
}

/// `dmi_id_init_attr_table`'s attributes, in its order, with the mode
/// `DEFINE_DMI_ATTR_WITH_SHOW` declares each with: the serials and the
/// UUID are root-only.
const DMI_ID_ATTRS: [(&str, narf_firmware_smbios::DmiField, u16); 22] = {
    use narf_firmware_smbios::DmiField as F;
    [
        ("bios_vendor", F::BiosVendor, 0o444),
        ("bios_version", F::BiosVersion, 0o444),
        ("bios_date", F::BiosDate, 0o444),
        ("bios_release", F::BiosRelease, 0o444),
        ("ec_firmware_release", F::EcFirmwareRelease, 0o444),
        ("sys_vendor", F::SysVendor, 0o444),
        ("product_name", F::ProductName, 0o444),
        ("product_version", F::ProductVersion, 0o444),
        ("product_serial", F::ProductSerial, 0o400),
        ("product_uuid", F::ProductUuid, 0o400),
        ("product_family", F::ProductFamily, 0o444),
        ("product_sku", F::ProductSku, 0o444),
        ("board_vendor", F::BoardVendor, 0o444),
        ("board_name", F::BoardName, 0o444),
        ("board_version", F::BoardVersion, 0o444),
        ("board_serial", F::BoardSerial, 0o400),
        ("board_asset_tag", F::BoardAssetTag, 0o444),
        ("chassis_vendor", F::ChassisVendor, 0o444),
        ("chassis_type", F::ChassisType, 0o444),
        ("chassis_version", F::ChassisVersion, 0o444),
        ("chassis_serial", F::ChassisSerial, 0o400),
        ("chassis_asset_tag", F::ChassisAssetTag, 0o444),
    ]
};

/// `get_modalias`'s fields, in its order. "Note new fields need to be
/// added at the end to keep compatibility with udev's hwdb which does
/// matches on "`cat dmi/id/modalias`*"."
const DMI_MODALIAS_FIELDS: [(&str, narf_firmware_smbios::DmiField); 16] = {
    use narf_firmware_smbios::DmiField as F;
    [
        ("bvn", F::BiosVendor),
        ("bvr", F::BiosVersion),
        ("bd", F::BiosDate),
        ("br", F::BiosRelease),
        ("efr", F::EcFirmwareRelease),
        ("svn", F::SysVendor),
        ("pn", F::ProductName),
        ("pvr", F::ProductVersion),
        ("rvn", F::BoardVendor),
        ("rn", F::BoardName),
        ("rvr", F::BoardVersion),
        ("cvn", F::ChassisVendor),
        ("ct", F::ChassisType),
        ("cvr", F::ChassisVersion),
        ("sku", F::ProductSku),
        ("pfa", F::ProductFamily),
    ]
};

/// `get_modalias`: `dmi`, then `:<prefix><value>` for each field the table
/// has, each value `ascii_filter`ed (only bytes above ' ' and below DEL,
/// and no ':'), then a closing ':'.
fn dmi_modalias(ident: &narf_firmware_smbios::DmiIdent) -> String {
    let mut out = String::from("dmi");
    for (prefix, field) in DMI_MODALIAS_FIELDS {
        let Some(value) = ident.get(field) else {
            continue;
        };
        out.push(':');
        out.push_str(prefix);
        out.extend(
            value
                .iter()
                .filter(|&&c| c > b' ' && c < 127 && c != b':')
                .map(|&c| char::from(c)),
        );
    }
    out.push(':');
    out
}

/// Linux `drivers/firmware/dmi-id.c` (`dmi_id_init`) and
/// `dmi_scan.c::dmi_init` for an SMBIOS table:
///
/// - class `dmi` device `id` at `/sys/devices/virtual/dmi/id`, linked from
///   `/sys/class/dmi/id`, with an attribute for each `dmi_ident[]` field
///   the table has ("%s\n" of the saved string), `modalias`, and a
///   writable `uevent` carrying `MODALIAS=` (`dmi_dev_uevent`);
/// - `/sys/firmware/dmi/tables/{smbios_entry_point,DMI}`, the entry point
///   and the walked table as root-only binary files.
///
/// Publishing again replaces what an earlier table published.
pub fn publish_dmi(table: &narf_firmware_smbios::RawTable) {
    let ident = narf_firmware_smbios::DmiIdent::decode(table);
    let root = get_root();
    let devices = get_or_create_child(&root, "devices");
    let virtual_devices = get_or_create_child(&devices, "virtual");
    let virtual_dmi = get_or_create_child(&virtual_devices, "dmi");
    virtual_dmi.remove_child("id");
    let id = get_or_create_child(&virtual_dmi, "id");
    // `ADD_DMI_ATTR`: only the fields the table has.
    for (name, field, mode) in DMI_ID_ATTRS {
        let Some(value) = ident.get(field) else {
            continue;
        };
        // `sys_dmi_field_show`. Byte strings that are not UTF-8 are shown
        // with U+FFFD in place of each invalid sequence.
        let shown = format!("{}\n", String::from_utf8_lossy(value));
        kobject_add_attr_mode(&id, name, mode, move || shown.clone());
    }
    let modalias = dmi_modalias(&ident);
    let shown = format!("{modalias}\n");
    kobject_add_attr(&id, "modalias", move || shown.clone());
    kobject_add_uevent_attr(&id, format!("MODALIAS={modalias}\n"));
    id.add_symlink("subsystem", "../../../../class/dmi");
    class_register("dmi").add_symlink("id", "../../devices/virtual/dmi/id");

    // `dmi_init`: `BIN_ATTR_SIMPLE_ADMIN_RO(smbios_entry_point)` and
    // `(DMI)`, sized `smbios_entry_point_size` and the walked `dmi_len`.
    let firmware = get_or_create_child(&root, "firmware");
    let dmi = get_or_create_child(&firmware, "dmi");
    dmi.remove_child("tables");
    let tables = get_or_create_child(&dmi, "tables");
    for (name, bytes) in [
        ("smbios_entry_point", table.entry_point()),
        ("DMI", table.bytes()),
    ] {
        kobject_add_sized_bin_attr(
            &tables,
            name,
            0o400,
            bytes.len() as u64,
            bin_blob_read(bytes.to_vec()),
        );
    }
    // `device_register` announces the device.
    kobject_emit_uevent(&id, crate::uevent::UeventAction::Add);
}

/// [`publish_dmi`] for the table the boot scan found, if any
/// (`dmi_id_init` and `dmi_init` return early without `dmi_available`).
pub fn populate_dmi() {
    if let Some(table) = narf_firmware_smbios::boot_table() {
        publish_dmi(table);
    }
}

/// A boot-time projection into the shared kobject registry. Providers must
/// tolerate refresh after devices probe; mounting sysfs only attaches a view
/// and never invokes these callbacks or recreates device state.
#[derive(Clone, Copy, Debug)]
pub struct SysfsProvider {
    pub name: &'static str,
    pub populate: fn(),
}

static PROVIDERS: IrqSafeSpinLock<Option<TcbVec<SysfsProvider>>> = IrqSafeSpinLock::new(None);

fn builtin_providers() -> TcbVec<SysfsProvider> {
    let mut providers = TcbVec::new();
    providers.extend_from_slice(&[
        SysfsProvider {
            name: "block",
            populate: populate_block_class,
        },
        SysfsProvider {
            name: "net",
            populate: populate_net_class,
        },
        SysfsProvider {
            name: "input",
            populate: populate_input_class,
        },
        SysfsProvider {
            name: "hidraw",
            populate: crate::hidraw::populate_hidraw_class,
        },
        SysfsProvider {
            name: "scsi_generic",
            populate: crate::scsi_generic::populate_scsi_generic_class,
        },
        SysfsProvider {
            name: "tty",
            populate: populate_tty_class,
        },
        SysfsProvider {
            name: "kernel",
            populate: populate_kernel_dir,
        },
        SysfsProvider {
            name: "clocksource",
            populate: clocksource::populate,
        },
        SysfsProvider {
            name: "hw_random",
            populate: hw_random::populate,
        },
        SysfsProvider {
            name: "edac",
            populate: edac::populate,
        },
        SysfsProvider {
            name: "numa",
            populate: populate_numa_nodes,
        },
        SysfsProvider {
            name: "weighted-interleave",
            populate: populate_weighted_interleave,
        },
        SysfsProvider {
            name: "cpu",
            populate: populate_cpu_devices,
        },
        SysfsProvider {
            name: "perf",
            populate: populate_perf_event_sources,
        },
        SysfsProvider {
            name: "leds",
            populate: populate_leds,
        },
        SysfsProvider {
            name: "power-supply",
            populate: populate_power_supply,
        },
        SysfsProvider {
            name: "thermal",
            populate: populate_thermal,
        },
        SysfsProvider {
            name: "hwmon",
            populate: populate_hwmon,
        },
        SysfsProvider {
            name: "rtc",
            populate: populate_rtc_class,
        },
        SysfsProvider {
            name: "dmi",
            populate: populate_dmi,
        },
        SysfsProvider {
            name: "firmware",
            populate: firmware::populate,
        },
    ]);
    providers
}

/// Register or replace a population callback, without running it. Device
/// bridges may also register kobjects directly when handling probe/hotplug.
pub fn register_provider(provider: SysfsProvider) {
    let mut guard = PROVIDERS.lock();
    let providers = guard.get_or_insert_with(builtin_providers);
    if let Some(old) = providers.iter_mut().find(|old| old.name == provider.name) {
        *old = provider;
    } else {
        providers.push(provider);
    }
}

/// Populate registered projections at boot or an explicit refresh point.
/// Callbacks execute without the provider registry lock held.
pub fn populate_all() {
    let providers = PROVIDERS
        .lock()
        .get_or_insert_with(builtin_providers)
        .clone();
    for provider in providers {
        (provider.populate)();
    }
    // PCI enumeration precedes the filesystem initcall. Build the canonical
    // hardware topology before class-specific late bridges attach net/DRM
    // children, so every PCI function—not only a driver-selected subset—has
    // its real `config` endpoint for lspci and libdrm.
    populate_pci_devices();
    // Stub class directories expected by userspace tooling.
    let root = get_root();
    let class_dir = get_or_create_child(&root, "class");
    get_or_create_child(&class_dir, "tty");
    // Stub top-level dirs.
    get_or_create_child(&root, "devices");
    let bus = get_or_create_child(&root, "bus");
    let pci = get_or_create_child(&bus, "pci");
    get_or_create_child(&pci, "devices");
    let firmware = get_or_create_child(&root, "firmware");
    get_or_create_child(&firmware, "acpi");
    let efi = get_or_create_child(&firmware, "efi");
    get_or_create_child(&efi, "efivars");
    let kernel = get_or_create_child(&root, "kernel");
    get_or_create_child(&kernel, "security");
    get_or_create_child(&kernel, "config");
    get_or_create_child(&kernel, "debug");
    get_or_create_child(&kernel, "tracing");
    let fs_dir = get_or_create_child(&root, "fs");
    get_or_create_child(&fs_dir, "cgroup");
    get_or_create_child(&fs_dir, "pstore");
    #[cfg(target_arch = "x86_64")]
    if narf_arch::x86_64::rdt::caps().l3_cat {
        get_or_create_child(&fs_dir, "resctrl");
    }
    let fuse_dir = get_or_create_child(&fs_dir, "fuse");
    get_or_create_child(&fuse_dir, "connections");
}

// ── Inode identity ───────────────────────────────────────────────────
//
// sysfs is kernfs: every directory, attribute and symlink is a
// `kernfs_node` whose id comes from `idr_alloc_cyclic(&root->ino_idr, kn,
// 1, ...)` in `__kernfs_new_node` (fs/kernfs/dir.c) and, on 64-bit, IS the
// inode number (`kernfs_ino` → `kernfs_id_ino`). The root is the first node
// allocated, id 1. NARF keeps the same shape: a kobject takes its id when it
// is created, an attribute or symlink when it is first looked up (NARF's
// attribute maps hold callbacks, not nodes), and every id comes from one
// counter so no two nodes share one. The whole mount is one superblock with
// its own anonymous `st_dev`.

const SYSFS_ROOT_INO: u64 = 1;
static KERNFS_NEXT_ID: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(2);
static SYSFS_DEV: crate::inode_id::LazyAnonDev = crate::inode_id::LazyAnonDev::new();

/// A new kernfs node id from the one sysfs counter. Public so a subsystem
/// that serves part of /sys itself (the watchdog class) numbers its nodes
/// in the same space.
pub fn kernfs_next_ino() -> u64 {
    KERNFS_NEXT_ID.fetch_add(1, core::sync::atomic::Ordering::Relaxed)
}

/// The sysfs superblock's `st_dev`.
pub fn sysfs_dev() -> u64 {
    SYSFS_DEV.get()
}

/// `InodeAttrs` for a sysfs node: the sysfs superblock's `st_dev`.
pub fn sysfs_attrs() -> crate::InodeAttrs {
    crate::InodeAttrs {
        dev: sysfs_dev(),
        ..Default::default()
    }
}

// ── SysFs FsInstance ─────────────────────────────────────────────────

/// `kobj_ns_grab_current(KOBJ_NS_TYPE_NET)`: the network namespace of the task that
/// mounts a sysfs.
static MOUNTER_NET_NS: AtomicUsize = AtomicUsize::new(0);

/// Install the function that tells [`SysFs::new`] whose network devices it shows.
pub fn install_mounter_net_ns(current: fn() -> u64) {
    MOUNTER_NET_NS.store(current as usize, Ordering::Release);
}

fn mounter_net_ns() -> u64 {
    let ptr = MOUNTER_NET_NS.load(Ordering::Acquire);
    if ptr == 0 {
        return 0;
    }
    // SAFETY: only `install_mounter_net_ns` stores here, a function of this type,
    // and it is not 0.
    let current: fn() -> u64 = unsafe { core::mem::transmute(ptr) };
    current()
}

/// The sysfs `FsInstance`.  Mount at `/sys`.
#[derive(Debug)]
pub struct SysFs {
    /// `kernfs_super_info::ns`: the network namespace whose devices it shows.
    net_ns: u64,
}

impl Default for SysFs {
    fn default() -> Self {
        Self::new()
    }
}

impl SysFs {
    /// A sysfs that the calling task mounts.
    pub fn new() -> Self {
        Self::of_net_ns(mounter_net_ns())
    }

    pub fn of_net_ns(net_ns: u64) -> Self {
        Self { net_ns }
    }
}

impl FsInstance for SysFs {
    fn root(&self) -> Arc<dyn DirOps> {
        Arc::new(SysRoot {
            net_ns: self.net_ns,
        })
    }
    fn name(&self) -> &str {
        "sysfs"
    }
    fn inode_identity(&self) -> usize {
        crate::shared_inodes::SYSFS
    }
}

// ── VFS nodes ─────────────────────────────────────────────────────────

/// The `/sys` root directory: delegates to the root Kobject.
#[derive(Debug)]
struct SysRoot {
    net_ns: u64,
}

impl DirOps for SysRoot {
    fn ino(&self) -> u64 {
        get_root().ino()
    }
    fn inode_attrs(&self) -> crate::InodeAttrs {
        sysfs_attrs()
    }
    fn lookup(&self, name: &str) -> Option<Arc<dyn FileOps>> {
        let kobj = get_root();
        // Text attrs: use find_attr_key so any dynamically-registered attr
        // is visible without a separate static allowlist.
        if let Some(attr_s) = kobj.find_attr_key(name) {
            return Some(Arc::new(SysAttrFile::new(
                kobj.clone(),
                attr_s,
                self.net_ns,
            )));
        }
        // Sub-kobjects look like directories
        if let Some(kobj) = kobj.get_child(name) {
            let net_ns = self.net_ns;
            return Some(Arc::new(SysDirMarker { kobj, net_ns }));
        }
        None
    }

    fn lookup_dir(&self, name: &str) -> Option<Arc<dyn DirOps>> {
        let kobj = get_root().get_child(name)?;
        let net_ns = self.net_ns;
        Some(Arc::new(SysNetDir { kobj, net_ns }))
    }

    fn iter<'a>(&'a self) -> Box<dyn Iterator<Item = DirEntry> + 'a> {
        let root = get_root();
        let names = root.child_names();
        let entries: Vec<DirEntry> = names
            .into_iter()
            .map(|n| {
                let leaked: &'static str = Box::leak(n.into_boxed_str());
                DirEntry {
                    name: leaked.into(),
                    file_type: FileType::Dir,
                }
            })
            .collect();
        Box::new(entries.into_iter())
    }

    fn enumerate(&self, cursor: usize, max: usize) -> Vec<(String, FileType)> {
        get_root()
            .child_names()
            .into_iter()
            .skip(cursor)
            .take(max)
            .map(|n| (n, FileType::Dir))
            .collect()
    }

    fn enumerate_async<'a>(
        &'a self,
        cursor: usize,
        max: usize,
    ) -> FsFuture<'a, alloc::vec::Vec<(alloc::string::String, FileType)>> {
        let r = self.enumerate(cursor, max);
        Box::pin(async move { Ok(r) })
    }

    /// `kernfs_fop_readdir`: positions are name hashes.
    fn readdir_async<'a>(&'a self, pos: u64, max: usize) -> FsFuture<'a, Vec<crate::ReaddirEntry>> {
        let entries = crate::readdir_by_name_hash(self.enumerate(0, usize::MAX), pos, max);
        Box::pin(async move { Ok(entries) })
    }
}

/// A directory that mirrors a `Kobject` node's children + attributes, as the sysfs
/// of network namespace `net_ns` shows it.
#[derive(Debug, Clone)]
struct SysNetDir {
    kobj: Arc<Kobject>,
    net_ns: u64,
}

/// The directory of `kobj` as the sysfs of network namespace `net_ns` has it.
#[doc(hidden)]
pub(crate) fn __net_dir_for_test(kobj: &Arc<Kobject>, net_ns: u64) -> Arc<dyn DirOps> {
    Arc::new(SysNetDir {
        kobj: kobj.clone(),
        net_ns,
    })
}

impl DirOps for SysNetDir {
    fn ino(&self) -> u64 {
        self.kobj.ino()
    }
    fn inode_attrs(&self) -> crate::InodeAttrs {
        sysfs_attrs()
    }
    fn lookup(&self, name: &str) -> Option<Arc<dyn FileOps>> {
        // Text attrs: use find_attr_key so any dynamically-registered attr
        // (backlight, leds, hwmon, etc.) is visible without a static list.
        if let Some(attr_s) = self.kobj.find_attr_key(name) {
            return Some(Arc::new(SysAttrFile::new(
                self.kobj.clone(),
                attr_s,
                self.net_ns,
            )));
        }
        // Binary attrs. Previously omitted, which made every bin attr
        // UNREACHABLE: `kobject_add_bin_attr` registered it, `has_attr`
        // reported it, and userspace still got ENOENT because neither lookup
        // nor enumerate consulted the map. That silently defeated the DRM
        // card's PCI `config` blob (libdrm reads it to identify the device)
        // and `/sys/kernel/notes`.
        if let Some(bin) = self.kobj.find_bin_attr_key(name) {
            return Some(Arc::new(SysBinAttrFile {
                kobj: self.kobj.clone(),
                attr_name: bin,
            }));
        }
        // Symlinks (subsystem/device/driver, …) — readlink reads the target.
        if let Some(link) = self.kobj.symlink_in(name, self.net_ns) {
            return Some(Arc::new(SysSymlinkFile {
                target: link.target.into(),
                ino: link.ino,
            }));
        }
        // Child dirs look like files so resolve() can stat them
        let net_ns = self.net_ns;
        if let Some(kobj) = self.kobj.get_child_in(name, net_ns) {
            return Some(Arc::new(SysDirMarker { kobj, net_ns }));
        }
        None
    }

    fn lookup_dir(&self, name: &str) -> Option<Arc<dyn DirOps>> {
        let net_ns = self.net_ns;
        let kobj = self.kobj.get_child_in(name, net_ns)?;
        Some(Arc::new(Self { kobj, net_ns }))
    }

    fn iter<'a>(&'a self) -> Box<dyn Iterator<Item = DirEntry> + 'a> {
        let child_names = self.kobj.child_names_in(self.net_ns);
        let attr_names = self.kobj.attr_names();
        let symlink_names = self.kobj.symlink_names_in(self.net_ns);
        let mut entries: Vec<DirEntry> = Vec::new();
        for n in child_names {
            let leaked: &'static str = Box::leak(n.into_boxed_str());
            entries.push(DirEntry {
                name: leaked.into(),
                file_type: FileType::Dir,
            });
        }
        for n in attr_names {
            entries.push(DirEntry {
                name: n.into(),
                file_type: FileType::File,
            });
        }
        for n in symlink_names {
            let leaked: &'static str = Box::leak(n.into_boxed_str());
            entries.push(DirEntry {
                name: leaked.into(),
                file_type: FileType::Symlink,
            });
        }
        Box::new(entries.into_iter())
    }

    fn enumerate(&self, cursor: usize, max: usize) -> Vec<(String, FileType)> {
        let child_names = self.kobj.child_names_in(self.net_ns);
        let attr_names = self.kobj.attr_names();
        // Binary attrs are files too. Omitting them here left every bin attr
        // absent from readdir — so `ls` denied the file existed even when a
        // by-name open would have worked, and consumers that scan a directory
        // (rather than opening a fixed path) never found it.
        let bin_attr_names = self.kobj.bin_attr_names();
        let symlink_names = self.kobj.symlink_names_in(self.net_ns);
        let mut all: Vec<(String, FileType)> = Vec::new();
        for n in child_names {
            all.push((n, FileType::Dir));
        }
        for n in attr_names {
            all.push((n.to_string(), FileType::File));
        }
        for n in bin_attr_names {
            all.push((n.to_string(), FileType::File));
        }
        for n in symlink_names {
            all.push((n, FileType::Symlink));
        }
        all.into_iter().skip(cursor).take(max).collect()
    }

    fn enumerate_async<'a>(
        &'a self,
        cursor: usize,
        max: usize,
    ) -> FsFuture<'a, alloc::vec::Vec<(alloc::string::String, FileType)>> {
        // getdents64 drives this (not the sync enumerate); without it every
        // sysfs directory read-dir comes back empty.
        let r = self.enumerate(cursor, max);
        Box::pin(async move { Ok(r) })
    }

    /// `kernfs_fop_readdir`: positions are name hashes, so a device or
    /// attribute removed while a directory is listed moves no other name.
    fn readdir_async<'a>(&'a self, pos: u64, max: usize) -> FsFuture<'a, Vec<crate::ReaddirEntry>> {
        let entries = crate::readdir_by_name_hash(self.enumerate(0, usize::MAX), pos, max);
        Box::pin(async move { Ok(entries) })
    }
}

/// A directory of the sysfs of the initial network namespace.
#[derive(Debug, Clone)]
pub struct SysKobjDir {
    pub kobj: Arc<Kobject>,
}

impl SysKobjDir {
    fn dir(&self) -> SysNetDir {
        SysNetDir {
            kobj: self.kobj.clone(),
            net_ns: 0,
        }
    }
}

impl DirOps for SysKobjDir {
    fn ino(&self) -> u64 {
        self.kobj.ino()
    }
    fn inode_attrs(&self) -> crate::InodeAttrs {
        sysfs_attrs()
    }
    fn lookup(&self, name: &str) -> Option<Arc<dyn FileOps>> {
        self.dir().lookup(name)
    }
    fn lookup_dir(&self, name: &str) -> Option<Arc<dyn DirOps>> {
        self.dir().lookup_dir(name)
    }
    fn iter<'a>(&'a self) -> Box<dyn Iterator<Item = DirEntry> + 'a> {
        let entries: Vec<DirEntry> = self.dir().iter().collect();
        Box::new(entries.into_iter())
    }
    fn enumerate(&self, cursor: usize, max: usize) -> Vec<(String, FileType)> {
        self.dir().enumerate(cursor, max)
    }
    fn enumerate_async<'a>(
        &'a self,
        cursor: usize,
        max: usize,
    ) -> FsFuture<'a, alloc::vec::Vec<(alloc::string::String, FileType)>> {
        let entries = self.enumerate(cursor, max);
        Box::pin(async move { Ok(entries) })
    }
    fn readdir_async<'a>(&'a self, pos: u64, max: usize) -> FsFuture<'a, Vec<crate::ReaddirEntry>> {
        let entries = crate::readdir_by_name_hash(self.enumerate(0, usize::MAX), pos, max);
        Box::pin(async move { Ok(entries) })
    }
}

/// Marker returned by `lookup` for a child that is a directory.
/// `stat()` reports `Dir` so `resolve()` knows to descend, and `as_dir()`
/// hands back the child's `SysKobjDir` so `getdents64`/`readdir` can
/// enumerate it — without this, opening a sysfs subdir (e.g.
/// `/sys/class/input`) as a file yielded a directory fd with no backing
/// `DirOps`, so `ls` (and libudev's `/sys/class/*` scan) saw it empty.
#[derive(Debug)]
struct SysDirMarker {
    kobj: Arc<Kobject>,
    net_ns: u64,
}

impl FileOps for SysDirMarker {
    fn ino(&self) -> u64 {
        // The directory's own id, as its `SysNetDir` reports it.
        self.kobj.ino()
    }
    fn inode_attrs(&self) -> crate::InodeAttrs {
        sysfs_attrs()
    }
    fn read<'a>(&'a self, _offset: u64, _buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        Box::pin(async move { Err(FsError::Unsupported) })
    }
    fn write<'a>(&'a self, _offset: u64, _buf: &'a [u8]) -> FsFuture<'a, usize> {
        Box::pin(async move { Err(FsError::ReadOnly) })
    }
    fn stat(&self) -> Stat {
        Stat {
            size: 0,
            blocks: 0,
            mode: Mode::DIR_RO,
            mtime_cycles: 0,
        }
    }
    fn as_dir(&self) -> Option<Arc<dyn DirOps>> {
        Some(Arc::new(SysNetDir {
            kobj: self.kobj.clone(),
            net_ns: self.net_ns,
        }))
    }
}

/// A sysfs symlink. `stat()` reports `Symlink` (so `readlink`/`lstat` treat
/// it as one) and `read()` returns the target verbatim — the same shape the
/// VFS path walker and `sys_readlink` use for symlinks elsewhere.
#[derive(Debug)]
struct SysSymlinkFile {
    target: String,
    ino: u64,
}

impl FileOps for SysSymlinkFile {
    fn ino(&self) -> u64 {
        self.ino
    }
    fn inode_attrs(&self) -> crate::InodeAttrs {
        sysfs_attrs()
    }
    fn read<'a>(&'a self, offset: u64, buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        Box::pin(async move {
            let bytes = self.target.as_bytes();
            let start = offset as usize;
            if start >= bytes.len() {
                return Ok(0);
            }
            let n = (bytes.len() - start).min(buf.len());
            buf[..n].copy_from_slice(&bytes[start..start + n]);
            Ok(n)
        })
    }
    fn write<'a>(&'a self, _offset: u64, _buf: &'a [u8]) -> FsFuture<'a, usize> {
        Box::pin(async move { Err(FsError::ReadOnly) })
    }
    fn stat(&self) -> Stat {
        Stat {
            size: self.target.len() as u64,
            blocks: 0,
            mode: Mode {
                file_type: FileType::Symlink,
                perms: 0o777,
            },
            mtime_cycles: 0,
        }
    }
}

/// A text attribute file: read calls the show-fn on demand;
/// write calls the store-fn if present, else returns `ReadOnly`.
#[derive(Clone)]
/// A binary sysfs attribute (`bin_attr`), read through the kobject's
/// registered reader at an arbitrary offset. Linux ref: `struct
/// bin_attribute` (include/linux/sysfs.h).
struct SysBinAttrFile {
    kobj: Arc<Kobject>,
    attr_name: &'static str,
}

impl fmt::Debug for SysBinAttrFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SysBinAttrFile")
            .field("attr", &self.attr_name)
            .finish_non_exhaustive()
    }
}

impl FileOps for SysBinAttrFile {
    fn ino(&self) -> u64 {
        self.kobj.node_ino(self.attr_name)
    }
    fn inode_attrs(&self) -> crate::InodeAttrs {
        sysfs_attrs()
    }
    fn read<'a>(&'a self, offset: u64, buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        if let Some(r) = bin_ops::read(&self.kobj, self.attr_name, offset, buf) {
            return Box::pin(async move { r });
        }
        let n = self
            .kobj
            .bin_attr_read(self.attr_name, offset as usize, buf)
            .ok_or(FsError::NoDevice);
        Box::pin(async move { n })
    }

    fn write<'a>(&'a self, offset: u64, buf: &'a [u8]) -> FsFuture<'a, usize> {
        let r = bin_ops::write(&self.kobj, self.attr_name, offset, buf);
        // A removed directory has let go of the writes.
        let without = if self.kobj.removed.load(Ordering::Acquire) {
            FsError::NoDevice
        } else {
            FsError::ReadOnly
        };
        Box::pin(async move { r.unwrap_or(Err(without)) })
    }

    fn validate_mmap(
        &self,
        offset: u64,
        len: usize,
        prot: u32,
        _flags: u32,
    ) -> Result<u32, FsError> {
        bin_ops::validate_mmap(&self.kobj, self.attr_name, offset, len)
            .unwrap_or(Ok(()))
            .map(|()| prot)
    }

    fn mmap_backing(&self, offset: u64, len: usize) -> Result<crate::MmapBacking, FsError> {
        bin_ops::mmap_backing(&self.kobj, self.attr_name, offset, len)
            .unwrap_or(Err(FsError::Unsupported))
    }

    /// The file's own, whichever lookup the mapping came from: the removal of the
    /// file finds its mappings by this.
    fn mmap_backing_identity(&self) -> usize {
        self.ino() as usize
    }

    fn stat(&self) -> Stat {
        Stat {
            size: self.kobj.bin_attr_size(self.attr_name).unwrap_or(0),
            blocks: 0,
            mode: Mode {
                file_type: FileType::File,
                perms: self.kobj.attr_mode(self.attr_name).unwrap_or(0o444),
            },
            mtime_cycles: 0,
        }
    }
}

struct AttrEvents {
    generation: AtomicU64,
    /// Notification-only wait queue. Readiness levels depend on each open's
    /// cursor, so the shared cell has no level bits of its own.
    waiters: Readiness,
}

struct SysAttrFile {
    kobj: Arc<Kobject>,
    /// The key into `kobj.attrs`; must be `&'static str` because it
    /// is stored as such in the `BTreeMap`.
    attr_name: &'static str,
    /// The network namespace whose sysfs the file is in.
    net_ns: u64,
    events: Arc<AttrEvents>,
    observed: AtomicU64,
    /// What the last read from the start gave, of an attribute that does
    /// something when it is read.
    effect: IrqSafeSpinLock<ArenaString>,
}

impl SysAttrFile {
    fn new(kobj: Arc<Kobject>, attr_name: &'static str, net_ns: u64) -> Self {
        let events = kobj
            .attr_events
            .lock()
            .get_or_insert_with(attr_name, || {
                shared_arc(AttrEvents {
                    generation: AtomicU64::new(1),
                    waiters: Readiness::new(0),
                })
            })
            .clone();
        Self {
            kobj,
            attr_name,
            net_ns,
            events,
            observed: AtomicU64::new(0),
            effect: IrqSafeSpinLock::new(ArenaString::new()),
        }
    }

    /// The attribute's text, for a read at `offset`.
    fn show(&self, offset: u64) -> Result<String, FsError> {
        let (kobj, name) = (&self.kobj, self.attr_name);
        if let Some(attr) = kobj.net_attr(name) {
            return kobj
                .active(name, || (attr.show)(self.net_ns))
                .ok_or(FsError::NoDevice);
        }
        let effect = kobj.read_effects.lock().get(name).cloned();
        let Some(effect) = effect else {
            // An open file outlives its attribute (`-ENODEV`).
            return kobj.attr_show_result(name).map_err(|error| match error {
                FsError::NotFound if !kobj.has_attr(name) => FsError::NoDevice,
                error => error,
            });
        };
        if offset == 0 {
            let text = kobj
                .active(name, || effect())
                .unwrap_or(Err(FsError::NoDevice))?;
            *self.effect.lock() = ArenaString::copy_from_str(&text);
            return Ok(text);
        }
        Ok(String::from(self.effect.lock().as_str()))
    }
}

impl fmt::Debug for SysAttrFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SysAttrFile")
            .field("attr", &self.attr_name)
            .finish_non_exhaustive()
    }
}

impl FileOps for SysAttrFile {
    fn open_instance(&self) -> Option<Arc<dyn FileOps>> {
        // Path lookup may be cached; only dup/fork share an open's cursor.
        let file = Self::new(self.kobj.clone(), self.attr_name, self.net_ns);
        Some(Arc::new(file))
    }

    fn poll_readiness(&self) -> u32 {
        let mut ready = crate::POLL_IN | crate::POLL_OUT;
        if self.observed.load(Ordering::Acquire) != self.events.generation.load(Ordering::Acquire) {
            ready |= crate::POLL_PRI | crate::POLL_ERR;
        }
        ready
    }

    fn arm_readiness(&self, id: u64, interest: u32, waker: &Waker) -> Option<Poll<u32>> {
        // Register before checking the per-open generation. A concurrent
        // notify either wakes this registration or is visible to the check.
        let _ = self.events.waiters.arm(id, interest, waker);
        let ready = self.poll_readiness() & interest;
        Some(if ready == 0 {
            Poll::Pending
        } else {
            self.events.waiters.disarm(id);
            Poll::Ready(ready)
        })
    }

    fn arm_readiness_persistent(&self, id: u64, interest: u32, waker: &Waker) -> Option<u32> {
        self.events.waiters.arm_persistent(id, interest, waker);
        Some(self.poll_readiness() & interest)
    }

    fn arm_readiness_exclusive(&self, id: u64, interest: u32, waker: &Waker) -> Option<Poll<u32>> {
        attr_wait::arm_exclusive(&self.kobj, self.attr_name, id, interest, waker)
            .or_else(|| self.arm_readiness(id, interest, waker))
    }

    fn disarm_readiness(&self, id: u64) -> bool {
        self.events.waiters.disarm(id);
        attr_wait::disarm(&self.kobj, self.attr_name, id);
        true
    }

    fn readiness_notifies(&self) -> bool {
        true
    }

    fn ino(&self) -> u64 {
        self.kobj.node_ino(self.attr_name)
    }
    fn inode_attrs(&self) -> crate::InodeAttrs {
        sysfs_attrs()
    }
    fn read<'a>(&'a self, offset: u64, buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        // Capture before show(), as kernfs_seq_show does. A notification
        // concurrent with generating the value must remain pending. Both
        // happen when the read is issued, as Linux's synchronous read does:
        // the future owns that snapshot, so a later attribute update cannot
        // change a read already in flight.
        if buf.is_empty() {
            return Box::pin(async { Ok(0) });
        }
        if attr_wait::read_blocked(&self.kobj, self.attr_name, offset) {
            return Box::pin(async { Err(FsError::WouldBlock) });
        }
        if offset == 0 {
            self.observed.store(
                self.events.generation.load(Ordering::Acquire),
                Ordering::Release,
            );
        }
        let content = self.show(offset);
        Box::pin(async move {
            let content = content?;
            let bytes = content.as_bytes();
            let start = offset as usize;
            if start >= bytes.len() {
                return Ok(0);
            }
            let slice = &bytes[start..];
            let n = slice.len().min(buf.len());
            buf[..n].copy_from_slice(&slice[..n]);
            Ok(n)
        })
    }

    /// Write to a sysfs attribute file.
    ///
    /// Delegates to the store callback registered via
    /// `kobject_add_writable_attr`.  Returns `FsError::ReadOnly` for
    /// read-only attributes (no store callback registered) and
    /// `FsError::PermissionDenied` for one declared without a write bit,
    /// whoever writes: a boot parameter with mode 0444 has a store for the
    /// command line alone (Linux `kernfs_fop_open`).
    /// Linux ref: `sysfs_kf_write` (fs/sysfs/file.c:160).
    fn write<'a>(&'a self, _offset: u64, buf: &'a [u8]) -> FsFuture<'a, usize> {
        let mode = self.kobj.attr_mode(self.attr_name);
        if mode.is_some_and(|mode| mode & 0o222 == 0) {
            return Box::pin(async { Err(FsError::PermissionDenied) });
        }
        let stored = match self.kobj.net_attr(self.attr_name) {
            Some(attr) => Some(
                self.kobj
                    .active(self.attr_name, || (attr.store)(self.net_ns, buf))
                    .unwrap_or(Err(FsError::NoDevice)),
            ),
            None => self.kobj.attr_store(self.attr_name, buf),
        };
        match stored {
            Some(Ok(())) => {
                let n = buf.len();
                Box::pin(async move { Ok(n) })
            }
            Some(Err(e)) => Box::pin(async move { Err(e) }),
            None => Box::pin(async move { Err(FsError::ReadOnly) }),
        }
    }

    fn stat(&self) -> Stat {
        let is_writable = self.kobj.attr_is_writable(self.attr_name);
        let text = match self.kobj.net_attr(self.attr_name) {
            Some(attr) => self
                .kobj
                .active(self.attr_name, || (attr.show)(self.net_ns)),
            None => self.kobj.attr_show(self.attr_name),
        };
        let size = text.map_or(0, |text| text.len() as u64);
        Stat {
            size,
            blocks: 0,
            mode: match self.kobj.attr_mode(self.attr_name) {
                Some(perms) => Mode {
                    file_type: FileType::File,
                    perms,
                },
                None if is_writable => Mode::FILE_RW,
                None => Mode::FILE_RO,
            },
            mtime_cycles: 0,
        }
    }
}

// ── Default mount helper ──────────────────────────────────────────────

/// Mount sysfs at `/sys` and populate standard subtrees.
/// Called from the `procfs-mount` initcall (replaces the old empty MemFs).
pub fn mount_sysfs() {
    use crate::{bootstrap_mount_authority, registry};
    let auth = bootstrap_mount_authority();
    let _ = registry().mount(&auth, "/sys", SysFs::new());
    populate_all();
}

use narf_kernel_test::{kernel_test_in, TestResult};

/// `cursor_blink` of the text console takes numbers as `strtoul` does.
fn smoke_sysfs_fbcon_cursor_blink() -> TestResult {
    use narf_console::vt::{cursor_may_blink, set_cursor_blink};
    let before = cursor_may_blink();
    populate_fbcon();
    let fbcon = get_root()
        .get_child("class")
        .and_then(|class| class.get_child("graphics"))
        .and_then(|class| class.get_child("fbcon"));
    let Some(kobj) = fbcon else {
        return TestResult::Fail("/sys/class/graphics/fbcon is not there");
    };
    let dir = SysKobjDir { kobj };
    let (Some(blink), Some(rotate)) = (dir.lookup("cursor_blink"), dir.lookup("rotate")) else {
        return TestResult::Fail("an attribute of fbcon is not there");
    };
    let blinks: Vec<bool> = [&b"0\n"[..], b"0x10", b"00", b"1\n", b"no"]
        .into_iter()
        .map(|text| crate::wait_sync(blink.write(0, text)) == Ok(text.len()) && cursor_may_blink())
        .collect();
    set_cursor_blink(before);
    let mut buf = [0u8; 8];
    let read = crate::wait_sync(rotate.read(0, &mut buf));
    if blinks != [false, true, false, true, false] {
        return TestResult::Fail("cursor_blink does not decide whether the cursor blinks");
    }
    if read != Ok(2) || &buf[..2] != b"0\n" {
        return TestResult::Fail("the text console is turned");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/sysfs", smoke_sysfs_fbcon_cursor_blink);

fn smoke_sysfs_active_vt_notifies_each_open() -> TestResult {
    crate::vt::__reset_for_test();
    populate_tty_class();
    let root = get_root();
    let tty0 = root
        .get_child("class")
        .unwrap()
        .get_child("tty")
        .unwrap()
        .get_child("tty0")
        .unwrap();
    let dir = SysKobjDir { kobj: tty0 };
    let first = dir.lookup("active").unwrap();
    let second = dir.lookup("active").unwrap();
    let mut buf = [0u8; 16];
    for file in [&first, &second] {
        if crate::wait_sync(file.read(0, &mut buf)) != Ok(5) || &buf[..5] != b"tty1\n" {
            return TestResult::Fail("initial active VT read");
        }
    }
    let changed = crate::POLL_PRI | crate::POLL_ERR;
    if first.poll_readiness() & changed != 0 {
        return TestResult::Fail("read must clear sysfs notification");
    }
    if crate::vt::activate(2).is_err() || first.poll_readiness() & changed != changed {
        return TestResult::Fail("VT activation must notify sysfs pollers");
    }
    // Poll delivery is not an acknowledgement: Linux kernfs consumes the
    // notification when the attribute is read, separately for each open.
    first.acknowledge_poll_readiness(changed);
    if first.poll_readiness() & changed != changed {
        return TestResult::Fail("poll consumed sysfs notification before read");
    }
    if crate::wait_sync(first.read(0, &mut buf)) != Ok(5) || &buf[..5] != b"tty2\n" {
        return TestResult::Fail("activated VT read");
    }
    if first.poll_readiness() & changed != 0 || second.poll_readiness() & changed != changed {
        return TestResult::Fail("sysfs notification cursors must be per open");
    }
    crate::vt::__reset_for_test();
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/sysfs/vt_notify",
    smoke_sysfs_active_vt_notifies_each_open
);

fn smoke_sysfs_numa_node_live_files() -> TestResult {
    populate_numa_nodes();
    let Some(devices) = get_root().get_child("devices") else {
        return TestResult::Fail("sysfs devices missing");
    };
    let Some(system) = devices.get_child("system") else {
        return TestResult::Fail("sysfs system missing");
    };
    let Some(nodes) = system.get_child("node") else {
        return TestResult::Fail("sysfs node root missing");
    };
    let Some(node0) = nodes.get_child("node0") else {
        return TestResult::Fail("sysfs node0 missing");
    };
    for node in 0..narf_memory::FRAME_MAX_NUMA_NODES as u32 {
        let present = narf_memory::online_node_mask() & (1u64 << node) != 0
            || node_cpulist_string(node) != "\n";
        if nodes.get_child(&format!("node{}", node)).is_some() != present {
            return TestResult::Fail("perf-visible node directory is phantom or missing");
        }
    }
    let Some(meminfo) = node0.attr_show("meminfo") else {
        return TestResult::Fail("node0 meminfo missing");
    };
    let value = |label: &str| -> Option<u64> {
        meminfo
            .lines()
            .find(|line| line.contains(label))
            .and_then(|line| line.split_ascii_whitespace().nth(3))
            .and_then(|field| field.parse().ok())
    };
    let (Some(total), Some(free), Some(used)) =
        (value("MemTotal:"), value("MemFree:"), value("MemUsed:"))
    else {
        return TestResult::Fail("node0 meminfo fields malformed");
    };
    if total != free.saturating_add(used) {
        return TestResult::Fail("node0 total != free + used");
    }
    let Some(numastat) = node0.attr_show("numastat") else {
        return TestResult::Fail("node0 numastat missing");
    };
    if !numastat.contains("numa_hit ") || !numastat.contains("other_node ") {
        return TestResult::Fail("node0 numastat fields missing");
    }
    let Some(vmstat) = node0.attr_show("vmstat") else {
        return TestResult::Fail("node0 vmstat missing");
    };
    if !vmstat.contains("nr_free_pages ") {
        return TestResult::Fail("node0 vmstat nr_free_pages missing");
    }
    let Some(cpu_member) = node0
        .symlink_names()
        .into_iter()
        .find(|name| name.starts_with("cpu"))
    else {
        return TestResult::Fail("node0 has no perf-compatible cpuN membership");
    };
    let expected_cpu = format!("../../cpu/{}", cpu_member);
    if node0.get_symlink(&cpu_member).as_deref() != Some(expected_cpu.as_str()) {
        return TestResult::Fail("node0 cpuN membership target is not Linux-compatible");
    }
    let Some(member) = node0
        .symlink_names()
        .into_iter()
        .find(|name| name.starts_with("memory"))
    else {
        return TestResult::Fail("node0 has no perf-compatible memoryN membership");
    };
    let expected = format!("../../memory/{}", member);
    if node0.get_symlink(&member).as_deref() != Some(expected.as_str()) {
        return TestResult::Fail("node0 memoryN membership target is not Linux-compatible");
    }
    let Some(memory) = system
        .get_child("memory")
        .and_then(|root| root.get_child(&member))
    else {
        return TestResult::Fail("memoryN membership has no block object");
    };
    if !matches!(
        memory.attr_show("state").as_deref(),
        Some("online\n" | "offline\n")
    ) {
        return TestResult::Fail("memoryN live state missing");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/sysfs", smoke_sysfs_numa_node_live_files);

fn smoke_sysfs_weighted_interleave_controls() -> TestResult {
    populate_weighted_interleave();
    let root = get_root();
    let Some(weighted) = root
        .get_child("kernel")
        .and_then(|k| k.get_child("mm"))
        .and_then(|mm| mm.get_child("mempolicy"))
        .and_then(|mp| mp.get_child("weighted_interleave"))
    else {
        return TestResult::Fail("weighted_interleave sysfs directory missing");
    };
    if weighted.attr_store("node0", b"7\n") != Some(Ok(()))
        || weighted.attr_show("node0").as_deref() != Some("7\n")
        || weighted.attr_show("auto").as_deref() != Some("false\n")
    {
        return TestResult::Fail("weighted_interleave node weight did not round-trip");
    }
    if !matches!(
        weighted.attr_store("node0", b"0\n"),
        Some(Err(FsError::InvalidData))
    ) {
        return TestResult::Fail("weighted_interleave accepted zero weight");
    }
    // Restore the global default so test order cannot affect allocation smokes.
    let _ = weighted.attr_store("node0", b"1\n");
    TestResult::Pass
}
kernel_test_in!("filesystem/sysfs", smoke_sysfs_weighted_interleave_controls);

fn smoke_sysfs_kernel_notes_has_gnu_build_id() -> TestResult {
    populate_kernel_dir();
    let Some(kernel) = get_root().get_child("kernel") else {
        return TestResult::Fail("sysfs kernel directory missing");
    };
    let mut note = [0u8; 64];
    let Some(read) = kernel.bin_attr_read("notes", 0, &mut note) else {
        return TestResult::Fail("sysfs kernel notes missing");
    };
    if read < 16 {
        return TestResult::Fail("kernel build-id note is truncated");
    }
    let namesz = u32::from_ne_bytes(note[0..4].try_into().unwrap());
    let descsz = u32::from_ne_bytes(note[4..8].try_into().unwrap());
    let note_type = u32::from_ne_bytes(note[8..12].try_into().unwrap());
    if namesz != 4 || descsz == 0 || note_type != 3 || &note[12..16] != b"GNU\0" {
        return TestResult::Fail("kernel notes lacks a valid GNU build-id");
    }
    let mut tail = [0u8; 8];
    if kernel.bin_attr_read("notes", read, &mut tail) != Some(0) {
        return TestResult::Fail("kernel notes EOF is not stable");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/sysfs",
    smoke_sysfs_kernel_notes_has_gnu_build_id
);

/// #4162: `/sys/kernel/sections/{.text,.data,.bss}` exist, render the
/// linker section starts, and are 0400 — not the 0444 default, since
/// the addresses defeat KASLR (Linux `kernel/ksysfs.c`).
fn smoke_sysfs_kernel_sections_root_only() -> TestResult {
    populate_kernel_dir();
    let Some(sections) = get_root()
        .get_child("kernel")
        .and_then(|k| k.get_child("sections"))
    else {
        return TestResult::Fail("/sys/kernel/sections missing");
    };
    for (name, addr) in narf_observability::kallsyms::section_addresses() {
        if sections.attr_mode(name) != Some(0o400) {
            return TestResult::Fail("kernel section attr is not 0400");
        }
        let want = format!("0x{:016x}\n", addr);
        if sections.attr_show(name).as_deref() != Some(want.as_str()) {
            return TestResult::Fail("kernel section attr renders the wrong address");
        }
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/sysfs", smoke_sysfs_kernel_sections_root_only);

/// `/sys/kernel/tracing` is there to mount tracefs on, and only the PMUs that can
/// be opened are listed.
fn smoke_sysfs_tracing_mount_point() -> TestResult {
    populate_kernel_dir();
    let Some(tracing) = get_root()
        .get_child("kernel")
        .and_then(|k| k.get_child("tracing"))
    else {
        return TestResult::Fail("/sys/kernel/tracing missing");
    };
    if tracing.attr_show("available_events").is_some() || tracing.get_child("events").is_some() {
        return TestResult::Fail("/sys/kernel/tracing has files without tracefs");
    }
    let devices = get_root()
        .get_child("bus")
        .and_then(|bus| bus.get_child("event_source"))
        .and_then(|source| source.get_child("devices"));
    if let Some(devices) = devices {
        if devices.get_child("kprobe").is_some() || devices.get_child("uprobe").is_some() {
            return TestResult::Fail("a PMU is listed that cannot be opened");
        }
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/sysfs", smoke_sysfs_tracing_mount_point);

// ── Reset helper for tests ────────────────────────────────────────────

/// Reset global sysfs state for test isolation.  NOT for production.
///
/// This empties the ONE tree every `SysFs` handle is a view of, and clears
/// the provider list with it — so after a call, `populate_all()` has nothing
/// to run and the boot-populated subtrees (`/sys/kernel`, `/sys/class/*`, …)
/// are gone for every case that runs later in the same image. The
/// kernel-test registry's order comes from a linker section, so "later" is
/// not something a test author can see or rely on.
///
/// A case that needs a standard subtree must therefore build it itself —
/// `populate_kernel_dir()` / `get_or_create_child()`, which do not go through
/// the cleared provider list — rather than inherit it. Both
/// `smoke_abi_inode_sysfs_dirs` and
/// `smoke_abi_fsx_link_without_link_op_is_eperm` do exactly that, the second
/// after spending a while failing with -ENOENT whenever link order put it
/// after one of these resets.
#[doc(hidden)]
pub fn __reset_for_test() {
    BLOCK_ADDS_EMITTED.store(false, core::sync::atomic::Ordering::Release);
    BLOCK_PUBLICATION.lock().clear();
    NET_PUBLICATION.lock().clear();
    *SYSFS_ROOT.lock() = None;
    *PROVIDERS.lock() = None;
}

// ── NUMA remainder admission (#3705) ────────────────────────────────
// Linux: `possible` is the hotplug-capable set from SRAT, `present`
// the populated subset; move_pages(2) needs CAP_SYS_NICE for another
// process and reports per-page status; AutoNUMA migrates only on
// sustained fault locality, never on a single hint fault.
pub mod numa_remainder {
    /// Present must be a subset of possible; render the honest bound
    /// (present) until SRAT hotplug flags give a wider possible set.
    pub fn possible_mask(present: u64, srat_hotplug: u64) -> u64 {
        present | (srat_hotplug & present)
    }

    pub fn move_pages_admissible(same_process: bool, privileged: bool) -> Result<(), i32> {
        if same_process || privileged {
            Ok(())
        } else {
            Err(-1) // EPERM
        }
    }

    /// AutoNUMA migration gate: migrate only when remote faults
    /// dominate local ones by the given factor over a full scan.
    pub fn autonuma_migrate(remote_faults: u64, local_faults: u64) -> bool {
        remote_faults > local_faults.saturating_mul(2) && remote_faults >= 16
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        #[test]
        fn numa_rules() {
            assert_eq!(possible_mask(0b101, 0b111), 0b101);
            assert!(move_pages_admissible(true, false).is_ok());
            assert_eq!(move_pages_admissible(false, false), Err(-1));
            assert!(autonuma_migrate(100, 10));
            assert!(!autonuma_migrate(20, 15));
            assert!(!autonuma_migrate(3, 0));
        }
    }
}
