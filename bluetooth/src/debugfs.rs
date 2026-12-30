// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `/sys/kernel/debug/bluetooth/hciN/` (Linux 7.4-rc6 `af_bluetooth.c`
//! `bt_debugfs`, `hci_core.c::hci_register_dev`, `hci_debugfs.c`), one
//! directory per live controller, removed when it detaches:
//!
//! - `manufacturer`, `hci_version`, `hci_revision` (0444, `%llu`): from
//!   HCI_Read_Local_Version_Information, zero until it completes.
//! - `hardware_error` (0444, `%llu`): the code of the last Hardware Error
//!   event (`hci_hardware_error_evt`), 0 before one.
//! - `device_id` (0444): `0000:0000:0000:0000` — NARF's mgmt has no
//!   SET_DEVICE_ID, so the Device ID record is never set.
//! - `device_list`, `blacklist`, `uuids` (0444): empty; the ADD_DEVICE and
//!   BLOCK_DEVICE registries are not exported here yet, and NARF's mgmt
//!   has no ADD_UUID.
//! - `blocked_keys` (0444): SET_BLOCKED_KEYS' keys with their types, newest
//!   first.
//! - `remote_oob` (0400): ADD_REMOTE_OOB_DATA's data, with which values are
//!   `present` (1 P-192, 2 P-256) and zeroes for those that are not.
//! - `use_debug_keys` (0444): `Y` when SET_DEBUG_KEYS has this side pair with
//!   the debug key pair (`HCI_USE_DEBUG_KEYS`).
//! - `sc_only_mode` (0444): `Y` in Secure Connections Only mode
//!   (`HCI_SC_ONLY`).
//! - `dev_class` (0444): the Class of Device (`0x%.2x%.2x%.2x`).
//! - `identity` (0400): `hci_copy_identity_address`, the local IRK and the
//!   current RPA; `random_address`, `static_address` (0444).
//! - `identity_resolving_keys` (0400): the peers' keys, loaded or from a
//!   pairing, newest first as `hci_add_irk`'s `list_add_rcu` leaves them,
//!   each with the private address its peer was last seen under.
//! - `rpa_timeout` (0644, `%llu`): for how many seconds a private address of
//!   this side is used, 30 to 86400 (EINVAL otherwise), from the next one on.
//! - `force_no_mitm` (0644, `Y` or `N`): pairings that this side asks for
//!   leave out the wish for protection against a middleman.
//! - `force_bredr_smp` (0644, `Y` or `N`), for a controller that does no
//!   Secure Connections on BR/EDR, which its first power-on shows: LE keys are
//!   made over any encrypted BR/EDR link.
//! - `min_key_size`, `max_key_size` (0644, `%llu`): the shortest and the
//!   longest LE key, in octets, that the next pairing agrees to: 7 to 16, the
//!   first not above the second (EINVAL otherwise).
//!
//! LINUX-GAP: not created — `features` (the bring-up reads no LMP / LE
//! feature pages), `voice_setting`, `inquiry_cache`, `white_list*` /
//! `resolv_list*` (sizes never read), `link_keys` (no BR/EDR link-key
//! store), `long_term_keys`, and the other tunables (`conn_info_*_age`,
//! `min_encrypt_key_size`, `auto_accept_delay`, sniff/idle timeouts,
//! `force_static_address`, LE connection and advertising parameters,
//! `auth_payload_timeout`, `force_*`, `quirk_*`):
//! NARF's pump uses fixed values for them, and a store nothing follows
//! would be a lie.

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use narf_lib::sync::SharedRegistryLock;
#[cfg(feature = "kernel-test")]
use narf_lib::tcb_arena::TcbArc;

use narf_filesystem::debugfs::{DebugDir, DebugFile};
use narf_filesystem::FsError;

use crate::controller::{self, ControllerInfo};
use crate::identity::{self, BlockedKey, Irk};

/// `"%llu\n"`, the `debugfs_create_u8`/`u16` format.
pub(crate) fn unsigned_text(value: u64) -> String {
    format!("{value}\n")
}

/// The controller index a `hciN` name stands for.
fn index_of(name: &str) -> Option<usize> {
    let digits = name.strip_prefix("hci")?;
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse().ok()
}

/// Reads one identity field of a controller.
type Getter = fn(&ControllerInfo) -> u64;

fn field(index: usize, out: &mut String, get: Getter) -> Result<(), FsError> {
    let info = controller::get_live(index).ok_or(FsError::NoDevice)?.info();
    out.push_str(&unsigned_text(get(&info)));
    Ok(())
}

/// `hdev->hw_error_code` per controller index; dropped with the
/// controller's directory.
static HW_ERROR: SharedRegistryLock<BTreeMap<usize, u8>> = SharedRegistryLock::new(BTreeMap::new());

/// `hci_hardware_error_evt`: keep controller `index`'s error code.
pub(crate) fn note_hardware_error(index: usize, code: u8) {
    HW_ERROR.lock().insert(index, code);
}

/// `%pMR`: a wire-order (little-endian) BD_ADDR, most significant first.
fn bdaddr_r(addr: &[u8; 6]) -> String {
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        addr[5], addr[4], addr[3], addr[2], addr[1], addr[0]
    )
}

/// `%*phN`: bytes as lowercase hex, no separator.
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// `remote_oob_show`'s lines; `peer` starts with the mgmt address type.
pub(crate) fn remote_oob_text(entries: &[([u8; 7], crate::mgmt::RemoteOob)]) -> String {
    let mut out = String::new();
    for (peer, data) in entries {
        let mut addr = [0u8; 6];
        addr.copy_from_slice(&peer[1..7]);
        let (p192, p256) = (data.p192.unwrap_or_default(), data.p256.unwrap_or_default());
        out.push_str(&format!(
            "{} (type {}) {} {} {} {} {}\n",
            bdaddr_r(&addr),
            peer[0],
            data.present(),
            hex(&p192.hash),
            hex(&p192.randomizer),
            hex(&p256.hash),
            hex(&p256.randomizer)
        ));
    }
    out
}

/// `identity_show`: `hci_copy_identity_address` (the static address,
/// random, when there is no public address or BR/EDR is off and a static
/// address is set; else the public address), the IRK and the RPA.
pub(crate) fn identity_text(bd_addr: &[u8; 6], state: &crate::mgmt::DebugState) -> String {
    let static_addr = state.static_addr.unwrap_or([0; 6]);
    let (addr, kind) = if *bd_addr == [0; 6] || (!state.bredr && static_addr != [0; 6]) {
        (static_addr, 1)
    } else {
        (*bd_addr, 0)
    };
    format!(
        "{} (type {}) {} {}\n",
        bdaddr_r(&addr),
        kind,
        hex(&state.irk),
        bdaddr_r(&state.rpa.unwrap_or([0; 6]))
    )
}

/// `identity_resolving_keys_show`, newest first.
pub(crate) fn irks_text(irks: &[Irk]) -> String {
    let mut out = String::new();
    for irk in irks.iter().rev() {
        let mut addr = [0u8; 6];
        addr.copy_from_slice(&irk.identity[1..]);
        out.push_str(&format!(
            "{} (type {}) {} {}\n",
            bdaddr_r(&addr),
            irk.identity[0],
            hex(&irk.key),
            bdaddr_r(&irk.rpa)
        ));
    }
    out
}

/// `blocked_keys_show`, newest first.
pub(crate) fn blocked_keys_text(keys: &[BlockedKey]) -> String {
    keys.iter()
        .rev()
        .map(|(kind, key)| format!("{kind} {}\n", hex(key)))
        .collect()
}

/// A text file of controller `index`.
type Show = fn(usize, &mut String) -> Result<(), FsError>;

fn live(index: usize) -> Result<ControllerInfo, FsError> {
    Ok(controller::get_live(index).ok_or(FsError::NoDevice)?.info())
}

fn state(index: usize) -> Result<crate::mgmt::DebugState, FsError> {
    live(index)?;
    Ok(crate::mgmt::debug_state(
        u16::try_from(index).map_err(|_| FsError::NoDevice)?,
    ))
}

/// `rpa_timeout_set`.
fn store_rpa_timeout(index: u16, text: &[u8]) -> Result<(), FsError> {
    core::str::from_utf8(text)
        .ok()
        .and_then(|t| t.trim().parse::<u32>().ok())
        .filter(|seconds| identity::set_rpa_timeout(index, *seconds))
        .map(drop)
        .ok_or(FsError::InvalidData)
}

/// A boolean as `kstrtobool` reads it.
fn boolean(text: &[u8]) -> Result<bool, FsError> {
    match text {
        [b'1' | b'y' | b'Y' | b't' | b'T', ..] | [b'o' | b'O', b'n' | b'N', ..] => Ok(true),
        [b'0' | b'n' | b'N' | b'f' | b'F', ..] | [b'o' | b'O', b'f' | b'F', ..] => Ok(false),
        _ => Err(FsError::InvalidData),
    }
}

/// `force_bredr_smp_write`: EALREADY for what it is.
fn store_bredr_smp(index: u16, text: &[u8]) -> Result<(), FsError> {
    let on = boolean(text)?;
    if crate::mgmt::forces_bredr_smp(index) == on {
        return Err(FsError::AlreadyStarted);
    }
    crate::mgmt::force_bredr_smp(index, on);
    Ok(())
}

/// `force_no_mitm_write`: EALREADY for what it is.
fn store_no_mitm(index: u16, text: &[u8]) -> Result<(), FsError> {
    let on = boolean(text)?;
    if crate::mgmt::leaves_out_mitm(index) == on {
        return Err(FsError::AlreadyStarted);
    }
    crate::mgmt::leave_out_mitm(index, on);
    Ok(())
}

/// `min_key_size_set`, `max_key_size_set`.
fn store_key_size(index: u16, longest: bool, text: &[u8]) -> Result<(), FsError> {
    core::str::from_utf8(text)
        .ok()
        .and_then(|t| t.trim().parse::<u8>().ok())
        .filter(|size| identity::set_key_size(index, longest, *size))
        .map(drop)
        .ok_or(FsError::InvalidData)
}

/// The `hci_debugfs.c` text files NARF backs, with their modes.
const FILES: [(&str, u16, Show); 14] = [
    ("hardware_error", 0o444, |i, out| {
        live(i)?;
        let code = HW_ERROR.lock().get(&i).copied().unwrap_or(0);
        out.push_str(&unsigned_text(code.into()));
        Ok(())
    }),
    ("device_id", 0o444, |i, out| {
        live(i)?;
        out.push_str("0000:0000:0000:0000\n");
        Ok(())
    }),
    ("device_list", 0o444, |i, _| live(i).map(drop)),
    ("blacklist", 0o444, |i, _| live(i).map(drop)),
    ("blocked_keys", 0o444, |i, out| {
        out.push_str(&blocked_keys_text(&state(i)?.blocked_keys));
        Ok(())
    }),
    ("uuids", 0o444, |i, _| live(i).map(drop)),
    ("remote_oob", 0o400, |i, out| {
        out.push_str(&remote_oob_text(&state(i)?.remote_oob));
        Ok(())
    }),
    ("use_debug_keys", 0o444, |i, out| {
        live(i)?;
        out.push_str(if crate::mgmt::uses_debug_keys(i as u16) {
            "Y\n"
        } else {
            "N\n"
        });
        Ok(())
    }),
    ("sc_only_mode", 0o444, |i, out| {
        live(i)?;
        let only = crate::mgmt::secure_connections(i as u16) == crate::smp::SecureConnections::Only;
        out.push_str(if only { "Y\n" } else { "N\n" });
        Ok(())
    }),
    ("dev_class", 0o444, |i, out| {
        let class = live(i)?.dev_class;
        out.push_str(&format!(
            "0x{:02x}{:02x}{:02x}\n",
            class[2], class[1], class[0]
        ));
        Ok(())
    }),
    ("identity", 0o400, |i, out| {
        let info = live(i)?;
        out.push_str(&identity_text(&info.bd_addr, &state(i)?));
        Ok(())
    }),
    ("random_address", 0o444, |i, out| {
        let addr = state(i)?.random_addr.unwrap_or([0; 6]);
        out.push_str(&format!("{}\n", bdaddr_r(&addr)));
        Ok(())
    }),
    ("static_address", 0o444, |i, out| {
        let addr = state(i)?.static_addr.unwrap_or([0; 6]);
        out.push_str(&format!("{}\n", bdaddr_r(&addr)));
        Ok(())
    }),
    ("identity_resolving_keys", 0o400, |i, out| {
        out.push_str(&irks_text(&state(i)?.irks));
        Ok(())
    }),
];

fn bt_dir() -> Option<DebugDir> {
    DebugDir::root().dir("bluetooth")
}

/// Bring `bluetooth/` in line with the live controllers.
fn refresh() {
    let Some(bt) = bt_dir() else {
        return;
    };
    let indices = controller::live_indices();
    let stale: Vec<String> = bt
        .names()
        .into_iter()
        .filter(|name| index_of(name).is_some_and(|i| !indices.contains(&i)))
        .collect();
    for name in stale {
        bt.remove(&name);
    }
    HW_ERROR.lock().retain(|index, _| indices.contains(index));
    for index in indices {
        let Some(dir) = bt.dir(&format!("hci{index}")) else {
            continue;
        };
        let files: [(&str, Getter); 3] = [
            ("manufacturer", |i| u64::from(i.manufacturer)),
            ("hci_version", |i| u64::from(i.hci_version)),
            ("hci_revision", |i| u64::from(i.hci_revision)),
        ];
        for (name, get) in files {
            dir.ensure_file(name, || {
                DebugFile::show(0o444, move |out| field(index, out, get))
            });
        }
        for (name, mode, show) in FILES {
            dir.ensure_file(name, || DebugFile::show(mode, move |out| show(index, out)));
        }
        dir.ensure_file("rpa_timeout", || {
            DebugFile::show(0o644, move |out| {
                live(index)?;
                let seconds = identity::rpa_timeout(index as u16);
                out.push_str(&unsigned_text(seconds.into()));
                Ok(())
            })
            .store(move |text| {
                live(index)?;
                store_rpa_timeout(index as u16, text)
            })
        });
        dir.ensure_file("force_no_mitm", || {
            DebugFile::show(0o644, move |out| {
                live(index)?;
                let on = crate::mgmt::leaves_out_mitm(index as u16);
                out.push_str(if on { "Y\n" } else { "N\n" });
                Ok(())
            })
            .store(move |text| {
                live(index)?;
                store_no_mitm(index as u16, text)
            })
        });
        if crate::mgmt::lacks_bredr_secure(index as u16) {
            dir.ensure_file("force_bredr_smp", || {
                DebugFile::show(0o644, move |out| {
                    live(index)?;
                    let on = crate::mgmt::forces_bredr_smp(index as u16);
                    out.push_str(if on { "Y\n" } else { "N\n" });
                    Ok(())
                })
                .store(move |text| {
                    live(index)?;
                    store_bredr_smp(index as u16, text)
                })
            });
        }
        for (name, longest) in [("min_key_size", false), ("max_key_size", true)] {
            dir.ensure_file(name, || {
                DebugFile::show(0o644, move |out| {
                    live(index)?;
                    let (min, max) = identity::key_sizes(index as u16);
                    let size = if longest { max } else { min };
                    out.push_str(&unsigned_text(size.into()));
                    Ok(())
                })
                .store(move |text| {
                    live(index)?;
                    store_key_size(index as u16, longest, text)
                })
            });
        }
    }
}

/// `bt_debugfs = debugfs_create_dir("bluetooth", NULL)`, kept in step with
/// the controller registry.
pub fn init() {
    if let Some(bt) = bt_dir() {
        bt.set_refresh("bluetooth", refresh);
    }
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use alloc::sync::Arc;
    use narf_filesystem::{FileOps, FsInstance};
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn read_now(file: &TcbArc<dyn FileOps>) -> Option<String> {
        use core::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};
        fn raw_waker() -> RawWaker {
            unsafe fn clone(_: *const ()) -> RawWaker {
                raw_waker()
            }
            unsafe fn no_op(_: *const ()) {}
            const VTAB: RawWakerVTable = RawWakerVTable::new(clone, no_op, no_op, no_op);
            RawWaker::new(core::ptr::null(), &VTAB)
        }
        // SAFETY: the vtable's functions do nothing, which is sound for one poll.
        let waker = unsafe { Waker::from_raw(raw_waker()) };
        let mut cx = Context::from_waker(&waker);
        let mut buf = [0u8; 256];
        let mut fut = file.read(0, &mut buf);
        let n = match fut.as_mut().poll(&mut cx) {
            Poll::Ready(Ok(n)) => n,
            _ => return None,
        };
        drop(fut);
        Some(String::from_utf8_lossy(&buf[..n]).into_owned())
    }

    /// The `%llu` texts, `hciN` parsing, a stale directory's removal, and
    /// each live controller's files reading its identity through debugfs.
    fn smoke_bluetooth_debugfs_hci_dirs_follow_controllers() -> TestResult {
        if unsigned_text(0) != "0\n" || unsigned_text(0x1d) != "29\n" {
            return TestResult::Fail("u8/u16 text");
        }
        if index_of("hci12") != Some(12)
            || index_of("hci").is_some()
            || index_of("hci1a").is_some()
            || index_of("sco").is_some()
        {
            return TestResult::Fail("hciN parse");
        }
        init();
        let Some(bt) = bt_dir() else {
            return TestResult::Fail("no bluetooth/");
        };
        let live = controller::live_indices();
        let unused = (0..).find(|i| !live.contains(i)).unwrap_or(usize::MAX);
        let stale = format!("hci{unused}");
        let _ = bt.dir(&stale);
        let root = narf_filesystem::debugfs::DebugFs::new().root();
        let Some(listed) = root.lookup_dir("bluetooth") else {
            return TestResult::Fail("bluetooth/ not reachable");
        };
        if listed.lookup_dir(&stale).is_some() || bt.contains(&stale) {
            return TestResult::Fail("stale hciN survived a refresh");
        }
        for index in controller::live_indices() {
            let Some(info) = controller::get_live(index).map(|c| c.info()) else {
                continue;
            };
            let Some(dir) = listed.lookup_dir(&format!("hci{index}")) else {
                return TestResult::Fail("live controller has no hciN");
            };
            let read = |name: &str| dir.lookup(name).and_then(|f| read_now(&f));
            if read("manufacturer") != Some(unsigned_text(info.manufacturer.into()))
                || read("hci_version") != Some(unsigned_text(info.hci_version.into()))
                || read("hci_revision") != Some(unsigned_text(info.hci_revision.into()))
            {
                return TestResult::Fail("hciN identity text");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "bluetooth/debugfs",
        smoke_bluetooth_debugfs_hci_dirs_follow_controllers
    );

    /// The `hci_debugfs.c` line formats (`%pMR`, `%*phN`, the identity
    /// address choice, newest-first IRKs, an LE OOB entry).
    fn smoke_bluetooth_debugfs_line_formats() -> TestResult {
        let oob = crate::mgmt::RemoteOob {
            p192: None,
            p256: Some(crate::smp::OobData {
                hash: [0x11; 16],
                randomizer: [0x22; 16],
            }),
        };
        let peer = [2, 0x06, 0x05, 0x04, 0x03, 0x02, 0xc1];
        let zero = "00".repeat(16);
        let want = format!(
            "c1:02:03:04:05:06 (type 2) 2 {zero} {zero} {} {}\n",
            "11".repeat(16),
            "22".repeat(16)
        );
        if remote_oob_text(&[(peer, oob)]) != want {
            return TestResult::Fail("remote_oob line");
        }
        let mut state = crate::mgmt::DebugState {
            bredr: true,
            ..Default::default()
        };
        let public = [0x66, 0x55, 0x44, 0x33, 0x22, 0x11];
        if identity_text(&public, &state)
            != format!("11:22:33:44:55:66 (type 0) {zero} 00:00:00:00:00:00\n")
        {
            return TestResult::Fail("public identity");
        }
        state.bredr = false;
        state.static_addr = Some([0x01, 0, 0, 0, 0, 0xc0]);
        state.irk = [0xab; 16];
        state.rpa = Some([0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x4f]);
        if identity_text(&public, &state)
            != format!(
                "c0:00:00:00:00:01 (type 1) {} 4f:0e:0d:0c:0b:0a\n",
                "ab".repeat(16)
            )
        {
            return TestResult::Fail("LE-only static identity");
        }
        let irks = [
            Irk {
                identity: [0, 1, 2, 3, 4, 5, 6],
                key: [0x01; 16],
                rpa: [1, 2, 3, 4, 5, 0x46],
            },
            Irk {
                identity: [1, 6, 5, 4, 3, 2, 0xc1],
                key: [0x02; 16],
                rpa: [0; 6],
            },
        ];
        let want = format!(
            "c1:02:03:04:05:06 (type 1) {} 00:00:00:00:00:00\n\
             06:05:04:03:02:01 (type 0) {} 46:05:04:03:02:01\n",
            "02".repeat(16),
            "01".repeat(16)
        );
        if irks_text(&irks) != want {
            return TestResult::Fail("identity_resolving_keys order/format");
        }
        let want = format!("2 {}\n0 {}\n", "02".repeat(16), "01".repeat(16));
        if blocked_keys_text(&[(0, [0x01; 16]), (2, [0x02; 16])]) != want {
            return TestResult::Fail("blocked_keys order/format");
        }
        TestResult::Pass
    }
    kernel_test_in!("bluetooth/debugfs", smoke_bluetooth_debugfs_line_formats);

    /// A registered controller's `hciN/` carries the backed files with
    /// Linux's modes and texts.
    fn smoke_bluetooth_debugfs_hci_files() -> TestResult {
        crate::transport::__test_reset();
        controller::__test_reset_controllers();
        crate::pump::__test_reset();
        crate::mgmt::__test_reset();
        let lb = Arc::new(crate::transport::LoopbackTransport::new("debugfs-fixture"));
        let transport: Arc<dyn crate::transport::HciTransport> = lb;
        crate::transport::register(transport.clone());
        let info = ControllerInfo {
            bd_addr: [0x66, 0x55, 0x44, 0x33, 0x22, 0x11],
            dev_class: [0x0c, 0x01, 0x1c],
            ..ControllerInfo::default()
        };
        let index = controller::register_ready_transport(transport, info);
        note_hardware_error(index, 0x2a);
        crate::mgmt::__test_set_capable(index as u16, false);
        init();
        let result = (|| {
            let dir = narf_filesystem::debugfs::DebugFs::new()
                .root()
                .lookup_dir("bluetooth")?
                .lookup_dir(&format!("hci{index}"))?;
            let read = |name: &str| dir.lookup(name).and_then(|f| read_now(&f));
            let mode = |name: &str| dir.lookup(name).map(|f| f.stat().mode.perms);
            let zero = "00".repeat(16);
            Some(
                read("dev_class")? == "0x1c010c\n"
                    && read("hardware_error")? == "42\n"
                    && read("device_id")? == "0000:0000:0000:0000\n"
                    && read("uuids")?.is_empty()
                    && read("use_debug_keys")? == "N\n"
                    && read("sc_only_mode")? == "N\n"
                    && read("static_address")? == "00:00:00:00:00:00\n"
                    && read("identity")?
                        == format!("11:22:33:44:55:66 (type 0) {zero} 00:00:00:00:00:00\n")
                    && read("remote_oob")?.is_empty()
                    && read("blocked_keys")?.is_empty()
                    && read("rpa_timeout")? == "900\n"
                    && store_rpa_timeout(index as u16, b"29\n").is_err()
                    && store_rpa_timeout(index as u16, b"60\n").is_ok()
                    && read("rpa_timeout")? == "60\n"
                    && mode("rpa_timeout")? == 0o644
                    && read("force_no_mitm")? == "N\n"
                    && store_no_mitm(index as u16, b"x\n").is_err()
                    && store_no_mitm(index as u16, b"N\n") == Err(FsError::AlreadyStarted)
                    && store_no_mitm(index as u16, b"Y\n").is_ok()
                    && store_no_mitm(index as u16, b"on\n") == Err(FsError::AlreadyStarted)
                    && read("force_no_mitm")? == "Y\n"
                    && store_no_mitm(index as u16, b"0\n").is_ok()
                    && read("force_no_mitm")? == "N\n"
                    && read("force_bredr_smp")? == "N\n"
                    && store_bredr_smp(index as u16, b"N\n") == Err(FsError::AlreadyStarted)
                    && store_bredr_smp(index as u16, b"Y\n").is_ok()
                    && read("force_bredr_smp")? == "Y\n"
                    && mode("force_bredr_smp")? == 0o644
                    && read("min_key_size")? == "7\n"
                    && read("max_key_size")? == "16\n"
                    && store_key_size(index as u16, false, b"6\n").is_err()
                    && store_key_size(index as u16, true, b"17\n").is_err()
                    && store_key_size(index as u16, false, b"10\n").is_ok()
                    && store_key_size(index as u16, true, b"9\n").is_err()
                    && read("min_key_size")? == "10\n"
                    && mode("max_key_size")? == 0o644
                    && mode("identity")? == 0o400
                    && mode("remote_oob")? == 0o400
                    && mode("dev_class")? == 0o444,
            )
        })();
        crate::transport::__test_reset();
        controller::__test_reset_controllers();
        crate::pump::__test_reset();
        crate::mgmt::__test_reset();
        match result {
            Some(true) => TestResult::Pass,
            Some(false) => TestResult::Fail("hciN file text or mode"),
            None => TestResult::Fail("hciN file missing"),
        }
    }
    kernel_test_in!("bluetooth/debugfs", smoke_bluetooth_debugfs_hci_files);
}
