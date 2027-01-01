// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! For the tests of the drivers: a driver with policies for CPUs that no machine
//! has, below a directory that nobody else sees. The policies get no task. The test
//! does the work of those ([`Bench::work`]).

use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use core::sync::atomic::{AtomicU32, Ordering};
use narf_lib::tcb_arena::TcbArc;

use narf_filesystem::sync_wait::wait_sync;
use narf_filesystem::sysfs::Kobject;
use narf_filesystem::FsError;
use narf_lib::cpumask::CpuMask;
use narf_scheduler::FreqHint;

use super::follow::{self, Follow};
use super::{sysfs, Core, CpuFreqError, CpuPolicy, Driver, Running};
use crate::cpufreq_common::store_hint;
use crate::freq_scale;

const CPUS: usize = 8;
const FIRST: usize = narf_lib::percpu::MAX_CPUS - CPUS;

/// Which of them are online, one bit each.
static ONLINE: AtomicU32 = AtomicU32::new(0);

fn is_online(cpu: u32) -> bool {
    let at = (cpu as usize).wrapping_sub(FIRST);
    at < CPUS && ONLINE.load(Ordering::Relaxed) & (1 << at) != 0
}

/// Lets this CPU change the frequency of others, as one that has a policy itself.
struct Nobody;

impl Follow for Nobody {
    fn update(&self, _cpu: usize, _now: u64, _io_wait: bool) {}
}

/// One at a time.
pub struct Bench {
    pub(super) core: Arc<Core>,
    root: TcbArc<Kobject>,
    this: CpuMask,
}

impl core::fmt::Debug for Bench {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Bench").finish_non_exhaustive()
    }
}

impl Bench {
    /// The number of the CPU of a test, from 0 to 7.
    pub const fn cpu(at: usize) -> u32 {
        (FIRST + at) as u32
    }

    pub fn new(driver: Arc<dyn Driver>) -> Self {
        ONLINE.store(0, Ordering::Relaxed);
        let root = Kobject::new_root("cpu");
        let core = Core::new(driver, root.clone(), is_online, false);
        sysfs::add_boost(&core);
        let this = CpuMask::single(narf_lib::percpu::current_cpu());
        let nobody: Arc<dyn Follow> = Arc::new(Nobody);
        follow::start(&this, &nobody);
        Self { core, root, this }
    }

    pub fn online(&self, at: usize) -> Result<(), CpuFreqError> {
        ONLINE.fetch_or(1 << at, Ordering::Relaxed);
        self.core.cpu_online(Self::cpu(at))
    }

    pub fn offline(&self, at: usize) {
        self.core.cpu_offline(Self::cpu(at));
        ONLINE.fetch_and(!(1 << at), Ordering::Relaxed);
    }

    pub fn policy(&self, at: usize) -> Option<Arc<CpuPolicy>> {
        self.core.policy_of(Self::cpu(at))
    }

    /// `cpufreq/policy<N>/` of the policy that came with the CPU at `at`, or
    /// `cpufreq/` itself.
    pub fn dir(&self, at: Option<usize>) -> Option<TcbArc<Kobject>> {
        let all = self.root.get_child("cpufreq")?;
        match at {
            Some(at) => all.get_child(&format!("policy{}", Self::cpu(at))),
            None => Some(all),
        }
    }

    /// Where the link `cpu<N>/cpufreq` of the CPU at `at` goes.
    pub fn link(&self, at: usize) -> Option<String> {
        let device = self.root.get_child(&format!("cpu{}", Self::cpu(at)))?;
        device.get_symlink("cpufreq")
    }

    pub fn read(&self, at: usize, file: &str) -> Result<String, FsError> {
        let dir = self.dir(Some(at)).ok_or(FsError::NotFound)?;
        dir.attr_show_result(file)
    }

    pub fn shows(&self, at: usize, file: &str, expected: &str) -> bool {
        self.read(at, file).as_deref() == Ok(expected)
    }

    pub fn write(&self, at: usize, file: &str, value: &str) -> Result<(), FsError> {
        let dir = self.dir(Some(at)).ok_or(FsError::NotFound)?;
        dir.attr_store(file, value.as_bytes())
            .unwrap_or(Err(FsError::NotFound))
    }

    /// What a scheduling policy asks for the CPU at `at`.
    pub fn hint(&self, at: usize, hint: FreqHint) {
        store_hint(FIRST + at, hint);
    }

    /// Have the governor of the CPU at `at` look at it at `now`, in ns, and do what it
    /// left to the task of the policy. False if the governor follows no load.
    pub fn update(&self, at: usize, now: u64, io_wait: bool) -> bool {
        let Some(policy) = self.policy(at) else {
            return false;
        };
        let follower: Arc<dyn Follow> = match policy.lock().governor.as_ref() {
            Some(Running::Schedutil(governor)) => governor.clone(),
            Some(Running::Dbs(governor)) => governor.clone(),
            _ => return false,
        };
        follower.update(FIRST + at, now, io_wait);
        self.work(at);
        true
    }

    /// What the task of the policy of the CPU at `at` has to do.
    pub fn work(&self, at: usize) {
        if let Some(policy) = self.policy(at) {
            if policy.worker.take() {
                policy.do_work(&mut policy.lock());
            }
        }
    }

    pub fn suspend(&self) {
        wait_sync(self.core.suspend());
    }

    pub fn resume(&self) {
        wait_sync(self.core.resume());
    }
}

impl Drop for Bench {
    fn drop(&mut self) {
        for at in 0..CPUS {
            self.offline(at);
            let cpu = FIRST + at;
            store_hint(cpu, FreqHint::Clear);
            narf_scheduler::cpu_capacity::set_cpu_limit(cpu as u32, 1, 1);
            freq_scale::set_freq_scale(&CpuMask::single(cpu), 1, 1);
            freq_scale::set_freq_ref(cpu, 0);
        }
        follow::stop(&self.this);
        crate::energy_model::forget(&(FIRST..FIRST + CPUS).collect());
        // The files and the policies hold each other.
        self.root.remove_child("cpufreq");
        let policies = core::mem::take(&mut *self.core.policies.lock());
        drop(policies);
    }
}
