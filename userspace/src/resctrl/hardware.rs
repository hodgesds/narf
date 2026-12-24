// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// NARF interrupts/src/speculation.rs (a6ab6bf18) supplies the synchronous IPI
// mailbox pattern. Linux counterpart: arch/x86/kernel/cpu/resctrl/rdtgroup.c.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, AtomicU8, Ordering};
use narf_arch::x86_64::{cache_topology, rdt};
use narf_filesystem::FsError;
use narf_lib::{percpu, smp, sync::IrqSafeSpinLock};

pub(super) fn io() -> FsError {
    FsError::Io(narf_block::BlockError::IOError)
}

const PROBE: u8 = 1;
const READ: u8 = 2;
const WRITE: u8 = 3;
const REFRESH: u8 = 4;
const AVAILABLE: u8 = 5;
const CLAIMED: u8 = 6;
const DONE: u8 = 7;
const FAILED: u8 = 8;
const UNSUPPORTED: u8 = 9;
const BUSY: u8 = 10;
struct Mailbox {
    phase: AtomicU8,
    input: AtomicU64,
    output: AtomicU64,
}
static REQUESTS: [Mailbox; smp::MAX_CPUS] = [const {
    Mailbox {
        phase: AtomicU8::new(0),
        input: AtomicU64::new(0),
        output: AtomicU64::new(0),
    }
}; smp::MAX_CPUS];
static VECTOR: IrqSafeSpinLock<Option<u8>> = IrqSafeSpinLock::new(None);

fn signature(caps: rdt::L3Allocation) -> u64 {
    u64::from(caps.shareable) << 32
        | (caps.cbm.count_ones() as u64) << 16
        | (caps.per_cpu as u64) << 10
        | (caps.sparse as u64) << 9
        | u64::from(caps.classes)
}

fn local(op: u8, arg: u64) -> Result<u64, FsError> {
    let class = (arg >> 32) as u16;
    match op {
        PROBE => {
            let caps = rdt::l3_allocation().ok_or(FsError::Unsupported)?;
            if rdt::current_allocation_class().map_err(|_| io())? != 0 {
                return Err(FsError::Busy);
            }
            Ok(signature(caps))
        }
        READ => rdt::allocation_mask(class).map(u64::from).ok_or_else(io),
        WRITE if rdt::program_allocation_mask(class, arg as u32) => Ok(0),
        REFRESH if narf_scheduler::cputime::refresh_cache_allocation() => Ok(0),
        AVAILABLE => Ok(u64::from(rdt::l3_class_available(class))),
        _ => Err(io()),
    }
}

fn handle(_: u64) -> narf_interrupts::IrqStatus {
    let request = &REQUESTS[percpu::current_cpu()];
    let op = request.phase.load(Ordering::Acquire);
    if (PROBE..=AVAILABLE).contains(&op)
        && request
            .phase
            .compare_exchange(op, CLAIMED, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    {
        let outcome = local(op, request.input.load(Ordering::Relaxed));
        let phase = match outcome {
            Ok(value) => {
                request.output.store(value, Ordering::Relaxed);
                DONE
            }
            Err(FsError::Busy) => BUSY,
            Err(FsError::Unsupported) => UNSUPPORTED,
            Err(_) => FAILED,
        };
        request.phase.store(phase, Ordering::Release);
    }
    narf_interrupts::IrqStatus::Handled
}

// Only the administrative transaction owner calls this. The issuer is pinned
// while addressing a CPU. An already-claimed command finishes before reuse.
fn call(cpu: usize, op: u8, arg: u64) -> Result<u64, FsError> {
    let mut vector = VECTOR.try_lock().ok_or(FsError::Busy)?;
    if cpu == percpu::current_cpu() {
        return local(op, arg);
    }
    if !narf_interrupts::x86_64::apic::x2apic_active()
        && !narf_interrupts::x86_64::apic::mmio_remapped()
    {
        return Err(FsError::Unsupported);
    }
    let vector = match *vector {
        Some(v) => v,
        None => {
            let v = narf_interrupts::vector::alloc_for_cpus().map_err(|_| FsError::NoSpace)?;
            narf_interrupts::install_handler_named(v, "resctrl-l3", 0, handle);
            *vector = Some(v);
            v
        }
    };
    let request = &REQUESTS[cpu];
    request.input.store(arg, Ordering::Relaxed);
    request.phase.store(op, Ordering::Release);
    narf_interrupts::x86_64::apic::send_fixed_ipi_cpu(cpu, vector);
    let start = narf_time::now_cycles();
    let timeout = narf_time::ns_to_cycles(100_000_000);
    loop {
        match request.phase.load(Ordering::Acquire) {
            DONE => return Ok(request.output.load(Ordering::Relaxed)),
            FAILED => return Err(io()),
            BUSY => return Err(FsError::Busy),
            UNSUPPORTED => return Err(FsError::Unsupported),
            phase if phase == op && narf_time::now_cycles().wrapping_sub(start) >= timeout => {
                if request
                    .phase
                    .compare_exchange(op, 0, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
                {
                    return Err(FsError::Busy);
                }
            }
            _ => {
                // Interrupts are masked here, and the target may be waiting
                // for this CPU before it takes the command.
                narf_lib::sync::service_masked_spin();
                core::hint::spin_loop();
            }
        }
    }
}

pub(super) struct Hardware {
    pub caps: rdt::L3Allocation,
    pub domains: BTreeMap<u32, Vec<usize>>,
    online: narf_lib::cpumask::CpuMask,
    #[cfg(any(test, feature = "kernel-test"))]
    fixture: Option<alloc::sync::Arc<IrqSafeSpinLock<Fixture>>>,
}

fn add_cpu(domains: &mut BTreeMap<u32, Vec<usize>>, id: u32, cpu: usize, per_cpu: bool) {
    let targets = domains.entry(id).or_default();
    if per_cpu || targets.is_empty() {
        targets.push(cpu);
    }
}

#[cfg(any(test, feature = "kernel-test"))]
struct Fixture {
    masks: [[u32; 2]; 4],
    fail: Option<(usize, u32)>,
}

impl Hardware {
    pub fn discover() -> Result<Self, FsError> {
        let count = smp::cpu_count();
        if count == 0 || count as usize > narf_lib::percpu::MAX_CPUS {
            return Err(FsError::Unsupported);
        }
        let online = narf_lib::cpumask::CpuMask::first_n(count as usize);
        if smp::online_bitmap() != online {
            return Err(FsError::Busy);
        }
        let caps = rdt::l3_allocation().ok_or(FsError::Unsupported)?;
        let mut domains = BTreeMap::<u32, Vec<usize>>::new();
        let mut representatives = Vec::<&cache_topology::CpuCache>::new();
        for cpu in 0..count as usize {
            let cache = cache_topology::cpu_caches(cpu)
                .iter()
                .find(|c| {
                    c.geometry.level == 3 && c.geometry.kind == cache_topology::CacheKind::Unified
                })
                .ok_or(FsError::Unsupported)?;
            // Early Zen can enumerate a CPUID-derived cache ID whose span
            // differs from CCX sharing. The Linux schemata key must identify
            // exactly one physical LLC in both directions.
            if representatives
                .iter()
                .any(|other| (other.id == cache.id) != other.shares_with(cache))
            {
                return Err(FsError::Unsupported);
            }
            if !domains.contains_key(&cache.id) {
                representatives.push(cache);
            }
            if call(cpu, PROBE, 0)? != signature(caps) {
                return Err(FsError::Unsupported);
            }
            add_cpu(&mut domains, cache.id, cpu, caps.per_cpu);
        }
        let hw = Self {
            caps,
            domains,
            online,
            #[cfg(any(test, feature = "kernel-test"))]
            fixture: None,
        };
        hw.stable()?;
        Ok(hw)
    }

    pub fn stable(&self) -> Result<(), FsError> {
        #[cfg(any(test, feature = "kernel-test"))]
        if self.fixture.is_some() {
            return Ok(());
        }
        if smp::online_bitmap() == self.online {
            Ok(())
        } else {
            Err(FsError::Busy)
        }
    }

    pub fn refresh(&self) -> Result<(), FsError> {
        self.stable()?;
        for cpu in self.online.iter() {
            self.call(cpu, REFRESH, 0)?;
        }
        self.stable()
    }

    pub fn available(&self, class: u16) -> Result<bool, FsError> {
        self.stable()?;
        for cpu in self.online.iter() {
            if self.call(cpu, AVAILABLE, u64::from(class) << 32)? == 0 {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Recovery accepts divergent siblings after CPU reset or a failed
    /// readback. Every target is attempted and verified before lease release.
    pub fn restore(&self, class: u16, masks: &BTreeMap<u32, u32>) -> Result<(), FsError> {
        self.stable()?;
        let mut failed = false;
        for (&domain, cpus) in &self.domains {
            let mask = masks[&domain];
            for &cpu in cpus {
                failed |= self
                    .call(cpu, WRITE, u64::from(class) << 32 | u64::from(mask))
                    .is_err();
            }
        }
        if failed {
            Err(io())
        } else {
            self.stable()
        }
    }

    fn call(&self, cpu: usize, op: u8, arg: u64) -> Result<u64, FsError> {
        #[cfg(any(test, feature = "kernel-test"))]
        if let Some(fixture) = &self.fixture {
            let mut f = fixture.lock();
            let class = (arg >> 32) as usize;
            return match op {
                READ => Ok(u64::from(f.masks[cpu][class])),
                WRITE => {
                    f.masks[cpu][class] = arg as u32;
                    if f.fail == Some((cpu, arg as u32)) {
                        f.fail = None;
                        Err(io())
                    } else {
                        Ok(0)
                    }
                }
                AVAILABLE => Ok(1),
                REFRESH => Ok(0),
                _ => Err(FsError::Unsupported),
            };
        }
        call(cpu, op, arg)
    }

    #[cfg(any(test, feature = "kernel-test"))]
    pub(super) fn fixture(per_cpu: bool) -> Self {
        let caps = rdt::L3Allocation {
            cbm: 0xff,
            shareable: 0,
            classes: 2,
            sparse: per_cpu,
            per_cpu,
        };
        let mut domains = BTreeMap::new();
        for (cpu, id) in [0, 7, 0, 7].into_iter().enumerate() {
            add_cpu(&mut domains, id, cpu, per_cpu);
        }
        Self {
            caps,
            domains,
            online: narf_lib::cpumask::CpuMask::first_n(4),
            fixture: Some(alloc::sync::Arc::new(IrqSafeSpinLock::new(Fixture {
                masks: [[0xff; 2]; 4],
                fail: None,
            }))),
        }
    }

    #[cfg(any(test, feature = "kernel-test"))]
    pub(super) fn fail_once(&self, cpu: usize, mask: u32) {
        self.fixture.as_ref().unwrap().lock().fail = Some((cpu, mask));
    }

    #[cfg(any(test, feature = "kernel-test"))]
    pub(super) fn observed(&self, class: usize) -> [u32; 4] {
        self.fixture
            .as_ref()
            .unwrap()
            .lock()
            .masks
            .map(|m| m[class])
    }

    #[cfg(any(test, feature = "kernel-test"))]
    pub(super) fn observe_unmount(&self) -> alloc::boxed::Box<dyn Fn() -> [[u32; 2]; 4]> {
        let registers = self.fixture.as_ref().unwrap().clone();
        alloc::boxed::Box::new(move || registers.lock().masks)
    }

    /// Read every hardware programming target before mutation. AMD siblings
    /// sharing a domain must agree for schemata to have an unambiguous value.
    pub fn masks(&self, class: u16) -> Result<BTreeMap<u32, u32>, FsError> {
        self.stable()?;
        let mut masks = BTreeMap::new();
        for (&domain, cpus) in &self.domains {
            for &cpu in cpus {
                let mask = u32::try_from(self.call(cpu, READ, u64::from(class) << 32)?)
                    .map_err(|_| io())?;
                if !self.caps.valid_mask(mask)
                    || masks.insert(domain, mask).is_some_and(|old| old != mask)
                {
                    return Err(io());
                }
            }
        }
        Ok(masks)
    }

    pub fn program(&self, class: u16, desired: &BTreeMap<u32, u32>) -> Result<(), FsError> {
        let before = self.masks(class)?;
        let mut writes = Vec::new();
        for (&domain, &mask) in desired {
            if !self.caps.valid_mask(mask) {
                return Err(FsError::InvalidData);
            }
            let cpus = self.domains.get(&domain).ok_or(FsError::InvalidData)?;
            let old = before[&domain];
            if old != mask {
                writes.extend(cpus.iter().map(|&cpu| (cpu, old, mask)));
            }
        }
        change(
            &writes,
            || {
                if narf_scheduler::cache_allocation::faulted() {
                    Err(io())
                } else {
                    self.stable()
                }
            },
            |cpu, mask| {
                self.call(cpu, WRITE, u64::from(class) << 32 | u64::from(mask))
                    .map(|_| ())
            },
        )
    }
}

fn change(
    writes: &[(usize, u32, u32)],
    stable: impl Fn() -> Result<(), FsError>,
    mut set: impl FnMut(usize, u32) -> Result<(), FsError>,
) -> Result<(), FsError> {
    let mut touched = 0;
    let result = (|| {
        for &(cpu, _, mask) in writes {
            stable()?;
            let attempt = set(cpu, mask);
            // Undelivered IPIs and unavailable transports made no write.
            // A firmware or readback failure may already have changed it.
            if !matches!(
                attempt,
                Err(FsError::Busy | FsError::Unsupported | FsError::NoSpace)
            ) {
                touched += 1;
            }
            attempt?;
        }
        stable()
    })();
    if result.is_err() {
        let mut failed = false;
        for &(cpu, old, _) in writes[..touched].iter().rev() {
            failed |= set(cpu, old).is_err();
        }
        if failed {
            super::taint();
            return Err(io());
        }
    }
    result
}

fn smoke_failed_readback_restores_all_targets() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    let mut masks = [0xf, 0xf, 0xff, 0xff];
    let mut attempts = 0;
    let writes = [(0, 0xf, 3), (1, 0xf, 3), (2, 0xff, 0xf0), (3, 0xff, 0xf0)];
    let result = change(
        &writes,
        || Ok(()),
        |cpu, mask| {
            masks[cpu] = mask;
            attempts += 1;
            if cpu == 2 && mask == 0xf0 {
                Err(io())
            } else {
                Ok(())
            }
        },
    );
    if result.is_ok() || masks != [0xf, 0xf, 0xff, 0xff] || attempts != 6 {
        return TestResult::Fail("partial per-CPU LLC update survived failed readback");
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!(
    "userspace/resctrl",
    smoke_failed_readback_restores_all_targets
);
