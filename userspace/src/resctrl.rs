// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Implements Linux's fs/resctrl/{rdtgroup.c,ctrlmondata.c} ABI at ecd997b0189a.
// NARF task identity and PID translation: userspace/src/task.rs and
// userspace/src/handlers/compat.inc.rs (a6ab6bf18).

mod hardware;
mod nodes;
#[cfg(any(test, feature = "kernel-test"))]
mod tests;

use alloc::{
    collections::BTreeMap,
    string::{String, ToString},
    sync::{Arc, Weak},
};
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use narf_arch::x86_64::rdt::L3Allocation;
use narf_filesystem::{FsError, FsInstance, MountRequest};
use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_arena::TcbArc;
use narf_scheduler::cache_allocation as cache;

type Masks = BTreeMap<u32, u32>;
static MOUNTED: AtomicBool = AtomicBool::new(false);
static TAINTED: AtomicBool = AtomicBool::new(false);
static SEQUENCE: AtomicU64 = AtomicU64::new(1);
/// The mounted one, for `/proc/<pid>/cpu_resctrl_groups`.
static CURRENT: IrqSafeSpinLock<Weak<Policy>> = IrqSafeSpinLock::new(Weak::new());

fn taint() {
    TAINTED.store(true, Ordering::Release);
}

fn admin() -> Result<(), FsError> {
    if crate::handlers::capable(21) {
        Ok(())
    } else {
        Err(FsError::OperationNotPermitted)
    }
}

struct Transaction<'a>(&'a AtomicBool);
impl<'a> Transaction<'a> {
    fn start(lock: &'a AtomicBool) -> Result<Self, FsError> {
        lock.compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .map_err(|_| FsError::Busy)?;
        Ok(Self(lock))
    }
}
impl Drop for Transaction<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

struct Group {
    token: u64,
    original: Masks,
}
struct Policy {
    hw: hardware::Hardware,
    busy: AtomicBool,
    programmed: AtomicBool,
    groups: IrqSafeSpinLock<BTreeMap<String, Group>>,
    root_before: Masks,
}

pub(crate) fn mount(request: &MountRequest<'_>) -> Result<TcbArc<dyn FsInstance>, FsError> {
    admin()?;
    if !request.options.is_empty() {
        return Err(FsError::InvalidData);
    }
    if TAINTED.load(Ordering::Acquire) || cache::faulted() {
        return Err(hardware::io());
    }
    let reservation = Transaction::start(&MOUNTED)?;
    let hw = hardware::Hardware::discover()?;
    let root_before = hw.masks(0)?;
    let policy = Arc::new(Policy {
        hw,
        root_before,
        busy: AtomicBool::new(false),
        programmed: AtomicBool::new(false),
        groups: IrqSafeSpinLock::new(BTreeMap::new()),
    });
    *CURRENT.lock() = Arc::downgrade(&policy);
    core::mem::forget(reservation); // Policy::drop releases the machine's lease.
    Ok(TcbArc::new(nodes::Mount(policy)))
}

/// `proc_resctrl_show`. NARF's groups are control groups; it has no monitoring
/// groups to name after `mon:`.
pub(crate) fn groups_of(task: u64) -> Result<String, FsError> {
    let mounted = CURRENT.lock().upgrade();
    let Some(policy) = mounted else {
        return Ok(String::from("res:\nmon:\n"));
    };
    let token = crate::task::with_task_ref(task, |task| {
        task.cputime.cache_allocation.load(Ordering::Acquire)
    })
    .ok_or(FsError::NoSuchProcess)?;
    let class = cache::effective_class(token);
    let name = if class == 0 {
        Some(String::from("/"))
    } else {
        let groups = policy.groups.lock();
        groups
            .iter()
            .find(|(_, group)| group.token as u8 as u16 == class)
            .map(|(name, _)| name.clone())
    };
    let name = name.ok_or(FsError::NotFound)?;
    Ok(alloc::format!("res:{name}\nmon:\n"))
}

impl Drop for Policy {
    fn drop(&mut self) {
        if !self.programmed.load(Ordering::Acquire) {
            MOUNTED.store(false, Ordering::Release);
            return;
        }
        let groups = core::mem::take(&mut *self.groups.lock());
        for group in groups.values() {
            cache::publish(group.token as u8 as u16, 0);
        }
        let mut failed = cache::active() && self.hw.refresh().is_err();
        for group in groups.values() {
            failed |= self
                .hw
                .restore(group.token as u8 as u16, &group.original)
                .is_err();
        }
        failed |= self.hw.restore(0, &self.root_before).is_err();
        if failed {
            taint();
        } else {
            cache::enable(false);
            cache::release_restored_registers();
        }
        MOUNTED.store(false, Ordering::Release);
    }
}

impl Policy {
    fn own_registers(&self) {
        self.programmed.store(true, Ordering::Release);
        cache::own_registers();
    }
    fn transaction(&self) -> Result<Transaction<'_>, FsError> {
        if TAINTED.load(Ordering::Acquire) || cache::faulted() {
            return Err(hardware::io());
        }
        Transaction::start(&self.busy)
    }

    fn class(&self, token: u64) -> Result<u16, FsError> {
        let class = cache::effective_class(token);
        if token == 0 || class != 0 {
            Ok(class)
        } else {
            Err(FsError::NotFound)
        }
    }

    fn create(&self, name: &str) -> Result<u64, FsError> {
        admin()?;
        let _guard = self.transaction()?;
        let groups = self.groups.lock();
        if matches!(name, "tasks" | "schemata" | "info") || groups.contains_key(name) {
            return Err(FsError::AlreadyExists);
        }
        if name.is_empty() || name.starts_with('.') || name.contains('/') || name.contains('\n') {
            return Err(FsError::InvalidData);
        }
        let used: alloc::vec::Vec<_> = groups.values().map(|g| g.token as u8 as u16).collect();
        drop(groups);
        let mut class = None;
        for candidate in 1..self.hw.caps.classes {
            if !used.contains(&candidate) && self.hw.available(candidate)? {
                class = Some(candidate);
                break;
            }
        }
        let class = class.ok_or(FsError::NoSpace)?;
        let sequence = SEQUENCE
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |old| {
                (old < u64::MAX >> 8).then_some(old + 1)
            })
            .map_err(|_| FsError::NoSpace)?;
        let token = (sequence << 8) | u64::from(class);
        let original = self.hw.masks(class)?;
        let defaults = original.keys().map(|&id| (id, self.hw.caps.cbm)).collect();
        self.own_registers();
        self.hw.program(class, &defaults)?;
        self.groups
            .lock()
            .insert(name.to_string(), Group { token, original });
        cache::publish(class, token);
        Ok(token)
    }

    fn remove(&self, name: &str) -> Result<(), FsError> {
        admin()?;
        let _guard = self.transaction()?;
        let (token, original) = self
            .groups
            .lock()
            .get(name)
            .map(|g| (g.token, g.original.clone()))
            .ok_or(FsError::NotFound)?;
        let class = self.class(token)?;
        cache::publish(class, 0);
        let result = (|| {
            if cache::active() {
                self.hw.refresh()?;
            }
            self.hw.program(class, &original)
        })();
        if let Err(error) = result {
            cache::publish(class, token);
            if cache::active() && self.hw.refresh().is_err() {
                taint();
            }
            return Err(error);
        }
        self.groups.lock().remove(name);
        if self.groups.lock().is_empty() {
            cache::enable(false);
        }
        Ok(())
    }

    fn schemata(&self, token: u64) -> Result<String, FsError> {
        let _guard = self.transaction()?;
        let masks = self.hw.masks(self.class(token)?)?;
        use core::fmt::Write;
        let mut text = String::from("L3:");
        for (i, (domain, mask)) in masks.iter().enumerate() {
            if i != 0 {
                text.push(';');
            }
            let _ = write!(text, "{domain}={mask:x}");
        }
        text.push('\n');
        Ok(text)
    }

    fn set_schemata(&self, token: u64, data: &str) -> Result<(), FsError> {
        admin()?;
        let _guard = self.transaction()?;
        let changed = parse_schemata(data, self.hw.caps, |id| self.hw.domains.contains_key(&id))?;
        let class = self.class(token)?;
        self.own_registers();
        self.hw.program(class, &changed)
    }

    fn tasks(&self, token: u64) -> Result<String, FsError> {
        use core::fmt::Write;
        let _guard = self.transaction()?;
        let class = self.class(token)?;
        let reader = crate::handlers::current_task_id();
        let mut tids = alloc::vec::Vec::new();
        for id in crate::task::task_ids() {
            if let Some(task) = crate::task::task_get(id) {
                if cache::effective_class(task.cputime.cache_allocation.load(Ordering::Acquire))
                    == class
                {
                    let Some(outer) = crate::handlers::task_to_linux_tid_raw(id)
                        .or_else(|| crate::handlers::task_to_pid_raw(id))
                    else {
                        continue;
                    };
                    let visible = crate::handlers::report_pid_to(reader, outer);
                    if visible != 0 && crate::handlers::task_of_visible_tid(visible) == Some(id) {
                        tids.push(visible);
                    }
                }
            }
        }
        tids.sort_unstable();
        let mut text = String::new();
        for tid in tids {
            let _ = writeln!(text, "{tid}");
        }
        Ok(text)
    }

    fn assign(&self, token: u64, data: &str) -> Result<(), FsError> {
        admin()?;
        let _guard = self.transaction()?;
        let class = self.class(token)?;
        if data.is_empty() || data.starts_with('\n') {
            return Ok(());
        }
        let list = data.trim_end();
        for field in list.strip_suffix(',').unwrap_or(list).split(',') {
            let field = field.trim();
            let field = field.strip_prefix('+').unwrap_or(field);
            let (digits, base) = if let Some(hex) = field
                .strip_prefix("0x")
                .or_else(|| field.strip_prefix("0X"))
            {
                (hex, 16)
            } else if field.starts_with('0') {
                (field, 8)
            } else {
                (field, 10)
            };
            let tid = i32::from_str_radix(digits, base).map_err(|_| FsError::InvalidData)?;
            self.assign_tid(
                token,
                class,
                u64::try_from(tid).map_err(|_| FsError::InvalidData)?,
            )?;
        }
        Ok(())
    }

    fn assign_tid(&self, token: u64, class: u16, tid: u64) -> Result<(), FsError> {
        let id = if tid == 0 {
            crate::handlers::current_task_id()
        } else {
            crate::handlers::task_of_visible_tid(tid).ok_or(FsError::NoSuchProcess)?
        };
        let task = crate::task::task_get(id).ok_or(FsError::NoSuchProcess)?;
        self.hw.stable()?;
        if class != 0 {
            cache::enable(true);
        }
        let old = task.cputime.cache_allocation.swap(token, Ordering::AcqRel);
        if old != token {
            if let Err(error) = self.hw.refresh() {
                task.cputime.cache_allocation.store(old, Ordering::Release);
                if self.hw.refresh().is_err() {
                    taint();
                }
                return Err(error);
            }
        }
        task.resctrl_inherit.store(token, Ordering::Release);
        Ok(())
    }
}

fn parse_schemata(
    data: &str,
    caps: L3Allocation,
    known: impl Fn(u32) -> bool,
) -> Result<Masks, FsError> {
    let mut masks = Masks::new();
    let line = data
        .trim()
        .strip_prefix("L3:")
        .ok_or(FsError::InvalidData)?;
    for pair in line.split(';') {
        let (domain, value) = pair.trim().split_once('=').ok_or(FsError::InvalidData)?;
        let id = domain.parse().map_err(|_| FsError::InvalidData)?;
        let value = value.strip_prefix("0x").unwrap_or(value);
        let mask = u32::from_str_radix(value, 16).map_err(|_| FsError::InvalidData)?;
        if !known(id) || !caps.valid_mask(mask) || masks.insert(id, mask).is_some() {
            return Err(FsError::InvalidData);
        }
    }
    Ok(masks)
}

fn smoke_schemata_domains() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    let caps = L3Allocation {
        cbm: 0xffff,
        shareable: 0,
        classes: 16,
        sparse: false,
        per_cpu: false,
    };
    let parse = |s| parse_schemata(s, caps, |id| matches!(id, 0 | 7));
    if !parse("L3:7=03c0;0=ff00\n").is_ok_and(|m| m[&7] == 0x3c0 && m[&0] == 0xff00)
        || !parse("L3:7=ff").is_ok_and(|m| m.len() == 1)
    {
        return TestResult::Fail("sparse domain IDs and partial updates");
    }
    for bad in [
        "L3:1=1",
        "L3:0=f;0=f",
        "L3:7=10000",
        "L3:0=5",
        "L2:0=1",
        "L3:",
        "L3:0=ff\nL3:7=1",
    ] {
        if parse(bad).is_ok() {
            return TestResult::Fail("invalid L3 schemata accepted");
        }
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!("userspace/resctrl", smoke_schemata_domains);
