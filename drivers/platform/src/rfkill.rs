// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Generic rfkill state surface — radios as state, not keycodes.
//!
//! Before this module, the laptop drivers decoded the airplane-mode
//! key (ASUS 0x5C, IdeaPad 0x0B, EC `_Q31`) into `KeyCode::RfKill`
//! and stopped there: no radio state existed anywhere, nothing tied
//! the key to the radios, and HP's rfkill2 firmware state block was
//! decoded into a private cache no consumer could read. This module
//! is the vendor-neutral registry those paths now share.
//!
//! ## Userspace surface (Linux rfkill ABI)
//!
//! `/sys/class/rfkill/rfkill<N>/` per registered radio:
//!
//! | file   | access | semantics                                             |
//! |--------|--------|-------------------------------------------------------|
//! | `name` | ro     | driver-provided radio name                            |
//! | `type` | ro     | `wlan` / `bluetooth` / `wwan` / `gps`                 |
//! | `index`| ro     | the `<N>`                                             |
//! | `persistent` | ro | the firmware keeps the soft block over a power cycle |
//! | `state`| rw     | 0 = soft-blocked, 1 = unblocked, 2 = hard-blocked; a store takes 0 or 1 |
//! | `soft` | rw     | software block; store drives the vendor radio switch  |
//! | `hard` | ro     | hardware block (firmware / kill-switch reported)      |
//! | `hard_block_reasons` | ro | why, as a hexadecimal mask                  |
//! | `uevent` | rw   | `RFKILL_NAME`, `_TYPE`, `_STATE`, `_HW_BLOCK_REASON`  |
//!
//! A store needs `CAP_NET_ADMIN`. A radio that comes, goes or changes its
//! state is also reported by a uevent with these variables.
//!
//! Reference: `Documentation/ABI/stable/sysfs-class-rfkill`,
//! `net/rfkill/core.c` (GPL-2.0-or-later). The `state` encoding is
//! `RFKILL_STATE_*` from `include/uapi/linux/rfkill.h`:
//! SOFT_BLOCKED = 0, UNBLOCKED = 1, HARD_BLOCKED = 2.
//!
//! ## Airplane-mode key
//!
//! [`toggle_all`] implements the rfkill-input behaviour for
//! `KEY_RFKILL`: if any radio is unblocked, block all; otherwise
//! unblock all. Vendor event handlers that decode the airplane key
//! call it in addition to pushing the keycode, so the key now has
//! an observable effect on radio state.

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};
use narf_lib::tcb_arena::TcbArc;

use narf_filesystem::sysfs::class_glue::sysfs_create_link;
use narf_filesystem::sysfs::{
    class_device_register, class_device_unregister, class_register, kobject_add_attr,
    kobject_add_live_uevent_attr, kobject_add_writable_attr, kobject_emit_uevent, Kobject,
};
use narf_filesystem::uevent::UeventAction;
use narf_filesystem::FsError;
use narf_lib::shared_alloc::SharedAllocScope;
use narf_lib::sync::SharedRegistryLock;

// ── Radio identity ────────────────────────────────────────────────────

/// Radio class, mirroring `enum rfkill_type` names on the sysfs
/// `type` attribute.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum RadioType {
    Wlan,
    Bluetooth,
    Wwan,
    Gps,
}

impl RadioType {
    /// The string Linux reports on `/sys/class/rfkill/*/type`.
    pub fn as_str(&self) -> &'static str {
        match self {
            RadioType::Wlan => "wlan",
            RadioType::Bluetooth => "bluetooth",
            RadioType::Wwan => "wwan",
            RadioType::Gps => "gps",
        }
    }

    /// `enum rfkill_type` as `/dev/rfkill` events carry it.
    pub fn uapi(&self) -> u8 {
        match self {
            RadioType::Wlan => 1,
            RadioType::Bluetooth => 2,
            RadioType::Wwan => 5,
            RadioType::Gps => 6,
        }
    }
}

/// Block state of one radio. `hard_blocked` is firmware-reported
/// (kill switch / BIOS state) and cannot be cleared from software;
/// `soft_blocked` is the software block this subsystem owns.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct RadioState {
    pub soft_blocked: bool,
    pub hard_blocked: bool,
}

impl RadioState {
    /// Linux `state` attribute encoding: hard block dominates.
    pub fn state_value(&self) -> u32 {
        if self.hard_blocked {
            2
        } else if self.soft_blocked {
            0
        } else {
            1
        }
    }

    /// True when the radio can transmit (neither block set).
    pub fn unblocked(&self) -> bool {
        !self.soft_blocked && !self.hard_blocked
    }
}

/// `RFKILL_HARD_BLOCK_SIGNAL`: the hardware's RF-kill signal is active.
pub const HARD_BLOCK_SIGNAL: u8 = crate::rfkill_dev::HARD_BLOCK_SIGNAL;
/// `RFKILL_HARD_BLOCK_NOT_OWNER`: the host does not own the radio.
pub const HARD_BLOCK_NOT_OWNER: u8 = 1 << 1;
/// `CAP_NET_ADMIN` (include/uapi/linux/capability.h).
const CAP_NET_ADMIN: u32 = 12;

/// Vendor radio-switch callback: drives the firmware radio off
/// (`blocked = true`) or on. Returns true when the firmware call
/// was issued without error.
pub type SetBlockFn = fn(blocked: bool) -> bool;

/// A radio switch that needs to know which radio it drives (one callback
/// for several radios, e.g. every wiphy): called with the radio's index.
pub type SetIndexedBlockFn = fn(idx: usize, blocked: bool) -> bool;

#[derive(Clone, Copy, Debug)]
enum Switch {
    Plain(SetBlockFn),
    Indexed(SetIndexedBlockFn),
}
impl Switch {
    fn set(self, idx: usize, blocked: bool) -> bool {
        match self {
            Switch::Plain(f) => f(blocked),
            Switch::Indexed(f) => f(idx, blocked),
        }
    }
}

#[derive(Debug)]
struct Radio {
    name: String,
    rtype: RadioType,
    state: RadioState,
    set_block: Option<Switch>,
    published: bool,
    /// `rfkill->hard_block_reasons`: zero if the driver gave none.
    hard_reasons: u8,
    /// `rfkill->persistent`: the driver knew the soft block when it
    /// registered the radio, since the firmware keeps it.
    persistent: bool,
    /// `rfkill->uevent_work` is queued.
    uevent_queued: bool,
    /// `rfkill->need_sync`: registered while its type was blocked as a whole,
    /// and not switched yet.
    need_sync: bool,
    /// Unregistered (`rfkill_unregister`): its index is never reused, as
    /// Linux never reuses an rfkill idx.
    removed: bool,
}

impl Radio {
    fn event(&self, idx: usize, op: u8) -> [u8; crate::rfkill_dev::EVENT_SIZE] {
        let mut event = crate::rfkill_dev::encode(
            idx as u32,
            self.rtype.uapi(),
            op,
            self.state.soft_blocked,
            self.state.hard_blocked,
        );
        event[crate::rfkill_dev::EVENT_SIZE - 1] = self.hard_reasons;
        event
    }

    /// `rfkill_dev_uevent`.
    fn uevent(&self) -> String {
        alloc::format!(
            "RFKILL_NAME={}\nRFKILL_TYPE={}\nRFKILL_STATE={}\nRFKILL_HW_BLOCK_REASON={:#x}\n",
            self.name,
            self.rtype.as_str(),
            self.state.state_value(),
            self.hard_reasons
        )
    }
}

/// Shared memory: a driver registers a radio from its own domain, and sysfs
/// and `/dev/rfkill` read it from others.
static RADIOS: SharedRegistryLock<Vec<Radio>> = SharedRegistryLock::new(Vec::new());
static SYSFS_PUBLISHED: AtomicBool = AtomicBool::new(false);
/// `rfkill_global_states[].cur`: what the last change of all radios of a type
/// asked for, by [`RadioType::uapi`]. A radio that comes later follows it.
static GLOBAL_BLOCKED: [AtomicBool; crate::rfkill_dev::NUM_TYPES as usize] =
    [const { AtomicBool::new(false) }; crate::rfkill_dev::NUM_TYPES as usize];

/// `rfkill_update_global_state`; `rtype` may be `RFKILL_TYPE_ALL`.
fn update_global_state(rtype: u8, blocked: bool) {
    for (index, state) in GLOBAL_BLOCKED.iter().enumerate() {
        if rtype == crate::rfkill_dev::TYPE_ALL || usize::from(rtype) == index {
            state.store(blocked, Ordering::Release);
        }
    }
}

/// `rfkill_sync`: give a radio that is new the state of its type. A new radio
/// starts unblocked, so only a blocked type has something to do.
fn sync(idx: usize) {
    let blocked = {
        let mut radios = RADIOS.lock();
        let Some(radio) = radios.get_mut(idx).filter(|r| r.need_sync && !r.removed) else {
            return;
        };
        radio.need_sync = false;
        GLOBAL_BLOCKED[usize::from(radio.rtype.uapi())].load(Ordering::Acquire)
    };
    if blocked {
        let _ = set_soft_block(idx, true);
    }
}

// ── Registry API ──────────────────────────────────────────────────────

/// Register a radio with the rfkill core. Idempotent by name: a
/// second registration under the same name returns the existing
/// index (vendor drivers can be initialised by both the WMI
/// dispatch layer and the registry probe without duplicating
/// sysfs entries). Returns the radio's index, which is also its
/// `rfkill<N>` number.
pub fn register_radio(name: &str, rtype: RadioType, set_block: Option<SetBlockFn>) -> usize {
    register(name, rtype, set_block.map(Switch::Plain), None)
}

/// [`register_radio`] for a radio whose firmware keeps the soft block, and
/// whose state is therefore known (`rfkill_init_sw_state` and
/// `rfkill_set_hw_state` before `rfkill_register`). Such a radio does not
/// follow the state of its type. The type follows the radio: every radio of it
/// gets the same soft block. The switches are called here, so the caller must
/// hold nothing that they take.
pub fn register_persistent_radio(
    name: &str,
    rtype: RadioType,
    set_block: Option<SetBlockFn>,
    state: RadioState,
) -> usize {
    register(name, rtype, set_block.map(Switch::Plain), Some(state))
}

/// [`register_radio`] with a switch that is told the radio's index.
pub fn register_radio_indexed(name: &str, rtype: RadioType, set_block: SetIndexedBlockFn) -> usize {
    register(name, rtype, Some(Switch::Indexed(set_block)), None)
}

fn register(
    name: &str,
    rtype: RadioType,
    set_block: Option<Switch>,
    known: Option<RadioState>,
) -> usize {
    // The sysfs node outlives this call and is read from other domains.
    let _shared = SharedAllocScope::enter();
    let need_sync =
        known.is_none() && GLOBAL_BLOCKED[usize::from(rtype.uapi())].load(Ordering::Acquire);
    let state = known.unwrap_or_default();
    let mut fresh = false;
    let idx = {
        let mut radios = RADIOS.lock();
        if let Some(i) = radios.iter().position(|r| r.name == name && !r.removed) {
            i
        } else {
            fresh = true;
            radios.push(Radio {
                name: String::from(name),
                rtype,
                state,
                set_block,
                published: false,
                hard_reasons: if state.hard_blocked {
                    HARD_BLOCK_SIGNAL
                } else {
                    0
                },
                persistent: known.is_some(),
                uevent_queued: false,
                need_sync,
                removed: false,
            });
            let idx = radios.len() - 1;
            crate::rfkill_dev::broadcast(radios[idx].event(idx, crate::rfkill_dev::OP_ADD));
            idx
        }
    };
    if SYSFS_PUBLISHED.load(Ordering::Acquire) {
        publish_one(idx);
    }
    if fresh && need_sync {
        // `schedule_work(&rfkill->sync_work)`: the switch may need locks that
        // the registering driver holds.
        narf_scheduler::spawn(async move { sync(idx) });
    }
    if fresh && known.is_some() {
        // `__rfkill_switch_all(rfkill->type, soft_blocked)`.
        apply_user_change(0, rtype.uapi(), true, state.soft_blocked);
    }
    idx
}

/// `rfkill_unregister`: the radio is gone (its device was removed). Every
/// `/dev/rfkill` reader gets `RFKILL_OP_DEL`; the index is not reused.
pub fn unregister_radio(idx: usize) {
    // `device_del`, while the radio is there for the event to describe.
    withdraw_one(idx);
    let mut radios = RADIOS.lock();
    if let Some(radio) = radios.get_mut(idx).filter(|r| !r.removed) {
        radio.removed = true;
        radio.set_block = None;
        crate::rfkill_dev::broadcast(radio.event(idx, crate::rfkill_dev::OP_DEL));
    }
}

/// Number of radio indices ever assigned (removed ones included).
pub fn radio_count() -> usize {
    RADIOS.lock().len()
}

/// Current cached state of radio `idx`; `None` once it is unregistered.
pub fn radio_state(idx: usize) -> Option<RadioState> {
    RADIOS
        .lock()
        .get(idx)
        .filter(|r| !r.removed)
        .map(|r| r.state)
}

/// Radio name of `idx`.
pub fn radio_name(idx: usize) -> Option<String> {
    RADIOS.lock().get(idx).map(|r| r.name.clone())
}

/// Update the cached state of a radio from a firmware refresh
/// (e.g. HP rfkill2), `rfkill_set_states`. Does not call the vendor
/// switch: this is the firmware→core direction. The firmware gives no reason
/// for a hard block, so the reasons stay as they are.
pub fn update_state(idx: usize, state: RadioState) {
    let _shared = SharedAllocScope::enter();
    report_changes(idx, |r| r.state = state);
}

/// Report (or clear) a hard block on radio `idx`: the kill switch, BIOS or
/// firmware state (`rfkill_set_hw_state`). Userspace cannot clear it.
pub fn set_hard_block(idx: usize, blocked: bool) {
    set_hard_block_reason(idx, blocked, HARD_BLOCK_SIGNAL);
}

/// [`set_hard_block`] for one or more of several reasons
/// (`rfkill_set_hw_state_reason`): the radio is blocked until the last of them
/// is cleared.
pub fn set_hard_block_reason(idx: usize, blocked: bool, reason: u8) {
    let _shared = SharedAllocScope::enter();
    report_changes(idx, |r| {
        if blocked {
            r.hard_reasons |= reason;
            r.state.hard_blocked = true;
        } else {
            r.hard_reasons &= !reason;
            if r.hard_reasons == 0 {
                r.state.hard_blocked = false;
            }
        }
    });
}

/// Let a driver change what is known of radio `idx`, from wherever it learns
/// of it, and report it. `/dev/rfkill` is told at once. The uevent is left to a
/// task (`schedule_work(&rfkill->uevent_work)`), which reports the state it
/// finds.
fn report_changes(idx: usize, change: impl FnOnce(&mut Radio)) {
    let queue = {
        let mut radios = RADIOS.lock();
        let Some(r) = radios.get_mut(idx).filter(|r| !r.removed) else {
            return;
        };
        let before = (r.state, r.hard_reasons);
        change(r);
        if before == (r.state, r.hard_reasons) {
            return;
        }
        crate::rfkill_dev::broadcast(r.event(idx, crate::rfkill_dev::OP_CHANGE));
        r.published && !core::mem::replace(&mut r.uevent_queued, true)
    };
    if queue {
        narf_scheduler::spawn(async move {
            if let Some(radio) = RADIOS.lock().get_mut(idx) {
                radio.uevent_queued = false;
            }
            emit_uevent(idx, UeventAction::Change);
        });
    }
}

/// Set (or clear) the software block on one radio: drives the
/// vendor switch first, and only caches the new state when the
/// firmware call succeeded (or no switch is registered). Returns
/// true on success. A hard-blocked radio stays blocked regardless
/// — clearing the soft block is still recorded, matching Linux,
/// where `soft` and `hard` are independent.
pub fn set_soft_block(idx: usize, blocked: bool) -> bool {
    // A write to `/dev/rfkill` comes in the node's domain. What the switch
    // starts, such as taking a wireless interface down, belongs to others.
    let _shared = SharedAllocScope::enter();
    let set_block = {
        let radios = RADIOS.lock();
        match radios.get(idx) {
            Some(r) if !r.removed => r.set_block,
            _ => return false,
        }
    };
    if let Some(f) = set_block {
        if !f.set(idx, blocked) {
            return false;
        }
    }
    let changed = {
        let mut radios = RADIOS.lock();
        match radios.get_mut(idx).filter(|r| !r.removed) {
            Some(r) if r.state.soft_blocked != blocked => {
                r.state.soft_blocked = blocked;
                crate::rfkill_dev::broadcast(r.event(idx, crate::rfkill_dev::OP_CHANGE));
                true
            }
            _ => false,
        }
    };
    if changed {
        emit_uevent(idx, UeventAction::Change);
    }
    true
}

/// Set the software block on every registered radio. Used by the
/// airplane-mode key path and by a global `soft` store.
pub fn set_all_soft_blocked(blocked: bool) {
    update_global_state(crate::rfkill_dev::TYPE_ALL, blocked);
    for i in 0..radio_count() {
        let _ = set_soft_block(i, blocked);
    }
}

/// `KEY_RFKILL` toggle semantics (Linux `rfkill-input`): if any
/// radio is currently unblocked, soft-block all of them; if all
/// are blocked, clear the soft block on all. Hard blocks are
/// firmware-owned and untouched either way.
pub fn toggle_all() {
    let any_unblocked = {
        let radios = RADIOS.lock();
        radios.iter().any(|r| !r.removed && r.state.unblocked())
    };
    set_all_soft_blocked(any_unblocked);
}

// ── /dev/rfkill ───────────────────────────────────────────────────────

/// A new `/dev/rfkill` reader, its queue holding one `ADD` per live radio
/// (`rfkill_fop_open`), subscribed under the registry lock.
pub(crate) fn open_reader() -> TcbArc<crate::rfkill_dev::RfkillFile> {
    for idx in 0..radio_count() {
        sync(idx);
    }
    let radios = RADIOS.lock();
    let initial = radios
        .iter()
        .enumerate()
        .filter(|(_, r)| !r.removed)
        .map(|(idx, r)| r.event(idx, crate::rfkill_dev::OP_ADD))
        .collect();
    crate::rfkill_dev::RfkillFile::open_with(initial)
}

/// A `/dev/rfkill` write (`rfkill_fop_write`): soft-block radio `idx`, or
/// with `all` every radio, whose type is `rtype` or any for
/// `RFKILL_TYPE_ALL`.
pub(crate) fn apply_user_change(idx: u32, rtype: u8, all: bool, soft: bool) {
    if all {
        update_global_state(rtype, soft);
    }
    let targets: Vec<usize> = {
        let radios = RADIOS.lock();
        radios
            .iter()
            .enumerate()
            .filter(|(i, r)| {
                !r.removed
                    && (all || *i as u32 == idx)
                    && (rtype == crate::rfkill_dev::TYPE_ALL || r.rtype.uapi() == rtype)
            })
            .map(|(i, _)| i)
            .collect()
    };
    for i in targets {
        let _ = set_soft_block(i, soft);
    }
}

// ── Power management ──────────────────────────────────────────────────

/// `rfkill_pm_ops`.
struct Pm;

impl narf_power::system_pm::AsyncSystemPm for Pm {
    fn prepare_suspend<'a>(&'a self) -> narf_power::system_pm::SystemPmFuture<'a> {
        alloc::boxed::Box::pin(async { Ok(()) })
    }

    fn resume_from_suspend<'a>(&'a self) -> narf_power::system_pm::SystemPmFuture<'a> {
        alloc::boxed::Box::pin(async {
            resume();
            Ok(())
        })
    }
}

/// `rfkill_resume`: the switches of the radios that are not persistent are set
/// again, since the machine may have forgotten them.
fn resume() {
    for idx in 0..radio_count() {
        let blocked = RADIOS
            .lock()
            .get(idx)
            .filter(|r| !r.removed && !r.persistent)
            .map(|r| r.state.soft_blocked);
        if let Some(blocked) = blocked {
            let _ = set_soft_block(idx, blocked);
        }
    }
}

// ── Sysfs publication ─────────────────────────────────────────────────

/// `kstrtoul(buf, 0, &state)` of a store that needs `CAP_NET_ADMIN`, limited
/// to 0 and 1.
fn stored_bit(buf: &[u8]) -> Result<bool, FsError> {
    if !narf_filesystem::caller_capable(CAP_NET_ADMIN) {
        return Err(FsError::OperationNotPermitted);
    }
    let value = core::str::from_utf8(buf)
        .ok()
        .and_then(|s| narf_filesystem::fsopts::kstrtou64(s, 0));
    match value {
        Some(0) => Ok(false),
        Some(1) => Ok(true),
        _ => Err(FsError::InvalidData),
    }
}

/// `soft_store` and `state_store`: a radio that is new gets the state of its
/// type first. A switch that fails leaves the state as it was, which the
/// program sees when it reads it.
fn store_soft_block(idx: usize, blocked: bool) {
    sync(idx);
    let _ = set_soft_block(idx, blocked);
}

/// The radio's directory.
fn published(idx: usize) -> Option<TcbArc<Kobject>> {
    class_register("rfkill").get_child(&alloc::format!("rfkill{idx}"))
}

fn emit_uevent(idx: usize, action: UeventAction) {
    let there = RADIOS
        .lock()
        .get(idx)
        .is_some_and(|r| r.published && !r.removed);
    if let Some(kobj) = published(idx).filter(|_| there) {
        kobject_emit_uevent(&kobj, action);
    }
}

/// `device_del`.
fn withdraw_one(idx: usize) {
    let _shared = SharedAllocScope::enter();
    emit_uevent(idx, UeventAction::Remove);
    let was = RADIOS
        .lock()
        .get_mut(idx)
        .is_some_and(|r| !r.removed && core::mem::take(&mut r.published));
    if was {
        let name = alloc::format!("rfkill{idx}");
        class_device_unregister(&class_register("rfkill"), &name);
    }
}

fn publish_one(idx: usize) {
    let (name, rtype) = {
        let mut radios = RADIOS.lock();
        match radios.get_mut(idx) {
            Some(r) if !r.published && !r.removed => {
                r.published = true;
                (r.name.clone(), r.rtype)
            }
            _ => return,
        }
    };

    let class = class_register("rfkill");
    let kobj = class_device_register(class.clone(), &alloc::format!("rfkill{}", idx));
    sysfs_create_link(&kobj, &class, "subsystem");

    kobject_add_attr(&kobj, "name", move || alloc::format!("{}\n", name));
    kobject_add_attr(&kobj, "type", move || {
        alloc::format!("{}\n", rtype.as_str())
    });
    kobject_add_attr(&kobj, "index", move || alloc::format!("{idx}\n"));
    kobject_add_attr(&kobj, "persistent", move || {
        let v = RADIOS.lock().get(idx).is_some_and(|r| r.persistent);
        alloc::format!("{}\n", u32::from(v))
    });
    kobject_add_writable_attr(
        &kobj,
        "state",
        move || {
            sync(idx);
            let v = radio_state(idx).map(|s| s.state_value()).unwrap_or(1);
            alloc::format!("{}\n", v)
        },
        move |buf| {
            store_soft_block(idx, !stored_bit(buf)?);
            Ok(())
        },
    );
    kobject_add_attr(&kobj, "hard", move || {
        let v = radio_state(idx).map(|s| s.hard_blocked as u32).unwrap_or(0);
        alloc::format!("{}\n", v)
    });
    kobject_add_writable_attr(
        &kobj,
        "soft",
        move || {
            sync(idx);
            let v = radio_state(idx).map(|s| s.soft_blocked as u32).unwrap_or(0);
            alloc::format!("{}\n", v)
        },
        move |buf| {
            store_soft_block(idx, stored_bit(buf)?);
            Ok(())
        },
    );
    kobject_add_attr(&kobj, "hard_block_reasons", move || {
        let v = RADIOS.lock().get(idx).map_or(0, |r| r.hard_reasons);
        alloc::format!("{v:#x}\n")
    });
    kobject_add_live_uevent_attr(&kobj, move || {
        RADIOS
            .lock()
            .get(idx)
            .map(Radio::uevent)
            .unwrap_or_default()
    });
    emit_uevent(idx, UeventAction::Add);
}

/// Publish `/sys/class/rfkill/rfkill<N>/` for every registered
/// radio. Called from a Stage::Late initcall, after the vendor
/// drivers (Stage::Subsys) have registered their radios. Radios
/// registered after publication are published on registration.
pub fn publish_sysfs() {
    SYSFS_PUBLISHED.store(true, Ordering::Release);
    crate::rfkill_dev::register();
    narf_power::system_pm::register_async_system_pm("rfkill", TcbArc::new(Pm));
    for i in 0..radio_count() {
        publish_one(i);
    }
}

// ── Test helpers ────────────────────────────────────────────────────────

/// Whether every domain can read the registry and the names in it.
#[doc(hidden)]
pub fn __is_shared() -> bool {
    let radios = RADIOS.lock();
    narf_memory::is_shared(radios.as_slice())
        && radios
            .iter()
            .all(|radio| narf_memory::is_shared(radio.name.as_str()))
}

/// Reset the rfkill registry for tests.
#[doc(hidden)]
pub fn __test_reset() {
    RADIOS.lock().clear();
    update_global_state(crate::rfkill_dev::TYPE_ALL, false);
    SYSFS_PUBLISHED.store(false, Ordering::Relaxed);
}
