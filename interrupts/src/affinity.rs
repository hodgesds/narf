// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
//
// Interrupt placement follows Linux kernel/irq/manage.c (irq_setup_affinity,
// irq_do_set_affinity, irq_set_affinity_locked, irq_thread_check_affinity),
// kernel/irq/chip.c (irq_startup, __irq_startup_managed),
// kernel/irq/cpuhotplug.c (migrate_one_irq, irq_affinity_online_cpu),
// kernel/irq/matrix.c (matrix_find_best_cpu{,_managed},
// irq_matrix_reserve_managed), kernel/irq/irqdesc.c (irq_affinity_setup,
// desc_smp_init), arch/x86/kernel/apic/vector.c (assign_vector_locked,
// assign_irq_vector_any_locked, assign_managed_vector, activate_reserved,
// activate_managed) and drivers/irqchip/irq-gic-v3-its.c (its_select_cpu,
// cpumask_pick_least_loaded), at ~/git/linux ecd997b0189a.

//! Interrupt affinity: where each device vector is delivered.
//!
//! Every allocated vector ([`crate::vector::alloc`]) is NARF's interrupt
//! number and has a descriptor here: Linux's `irq_desc` affinity state
//! (`irq_common_data.affinity`, the effective CPU, the NUMA node,
//! `IRQD_AFFINITY_MANAGED`, `IRQD_AFFINITY_SET`, started / managed shutdown,
//! `desc->affinity_hint`) and the per-CPU vector matrix (`struct
//! irq_matrix`).
//!
//! The life of a device vector, as Linux's MSI domain runs it:
//!
//! 1. [`irq_domain_alloc_desc`] — `__irq_domain_alloc_irqs(.., node, ..,
//!    affinity)`: the bus records the device's NUMA node (`dev_to_node`)
//!    and, for a managed vector of a multiqueue block
//!    ([`crate::group_cpus::irq_create_affinity_masks`]), its spread mask,
//!    which is reserved on every CPU of the mask
//!    (`irq_matrix_reserve_managed`). An unmanaged vector only reserves: no
//!    CPU is chosen yet (x86 reservation mode).
//! 2. [`irq_startup`] — `request_irq` → `irq_startup`: the core chooses
//!    the CPU and the chip writes the message for it. Unmanaged:
//!    `irq_setup_affinity` builds the mask (a user `IRQD_AFFINITY_SET` mask
//!    that still has an online CPU, else `irq_default_affinity`; ∩ online;
//!    narrowed to the device's node when that leaves a CPU), then the
//!    vector domain picks the CPU of it with the most free vectors (x86
//!    `matrix_find_best_cpu`, falling back as `assign_irq_vector_any_locked`
//!    does: affinity ∩ node, affinity, node, online) or the least-loaded
//!    one (ITS `its_select_cpu`). A GIC takes the first one for an SPI
//!    (`gic_set_affinity`). Managed: the CPU of its mask with the
//!    fewest managed vectors; with no online CPU in the mask the vector is
//!    left shut down (masked) until one comes online.
//! 3. [`irq_set_affinity`] — `/proc/irq/N/smp_affinity`, drivers'
//!    `irq_set_affinity_and_hint`: `irq_do_set_affinity` through the chip
//!    hook ([`Retarget`]), `IRQD_AFFINITY_SET` from then on. Managed
//!    vectors refuse user space ([`irq_can_set_affinity_usr`]).
//! 4. CPU hotplug — [`irq_migrate_all_off_cpu`] /
//!    [`irq_affinity_online_cpu`] (`irq_migrate_all_off_this_cpu`,
//!    `irq_affinity_online_cpu`): unmanaged vectors move off a dying CPU,
//!    managed ones whose whole mask goes offline shut down and start again
//!    when a CPU of the mask returns.
//!
//! Each placement bumps the vector's thread-affinity generation
//! (`irq_set_thread_affinity` → `IRQTF_AFFINITY`), which the vector's
//! handler tasks ([`crate::irq_thread`]) check to follow it.
//!
//! NARF's vectors are global — the same IDT slot / LPI on every CPU — so
//! the matrix keeps per-CPU counts, not per-CPU bitmaps.

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use narf_lib::cpumask::{AtomicCpuMask, CpuMask};
use narf_lib::percpu::MAX_CPUS;
use narf_lib::sync::IrqSafeSpinLock;

/// Why an affinity call was refused.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum AffinityError {
    /// No interrupt is allocated at the vector (`irq_get_desc_lock` found
    /// no descriptor: `-EINVAL`).
    NoVector,
    /// The vector's chip cannot move it (`!irq_can_set_affinity`:
    /// `-EINVAL`).
    NotSettable,
    /// The mask holds no online CPU (`-EINVAL`).
    NoOnlineCpu,
    /// The chip failed to move it (`-EIO`).
    Chip,
    /// No CPU of the mask has a free vector (`irq_matrix_alloc`:
    /// `-ENOSPC`).
    NoSpace,
}

impl AffinityError {
    /// The positive errno Linux returns.
    pub const fn errno(self) -> i32 {
        match self {
            AffinityError::Chip => 5,
            AffinityError::NoSpace => 28,
            _ => 22,
        }
    }
}

/// Linux `struct irq_affinity_desc`: a vector's affinity at allocation and
/// whether the core manages it.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct IrqAffinityDesc {
    /// The CPUs the vector may be delivered to.
    pub mask: CpuMask,
    /// `is_managed`: spread by the kernel, not movable from user space,
    /// shut down while none of `mask` is online.
    pub is_managed: bool,
}

static HINTS: IrqSafeSpinLock<[Option<CpuMask>; 256]> = IrqSafeSpinLock::new([None; 256]);

/// `irq_update_affinity_hint(irq, m)`: record (`Some`) or clear (`None`)
/// the hint of an allocated vector.
pub fn irq_update_affinity_hint(vector: u8, mask: Option<&CpuMask>) -> Result<(), AffinityError> {
    if !crate::vector::is_allocated(vector) {
        return Err(AffinityError::NoVector);
    }
    HINTS.lock()[usize::from(vector)] = mask.copied();
    Ok(())
}

/// `desc->affinity_hint` of `vector`.
pub fn affinity_hint(vector: u8) -> Option<CpuMask> {
    HINTS.lock()[usize::from(vector)]
}

/// How a vector's interrupt is moved to another CPU: the MSI domain's
/// `irq_chip::irq_set_affinity` (x86 `msi_set_affinity` → vector domain →
/// `irq_chip_write_msi_msg`; arm64 `its_set_affinity` → MOVI). Returned by
/// the chip half of [`irq_startup`] (`narf_bus::msix`, `narf_bus::msi`); a
/// vector without one cannot be moved (`!irq_can_set_affinity`).
#[derive(Copy, Clone, Debug)]
pub struct Retarget {
    /// Diagnostic name (`irq_chip::name`).
    pub kind: &'static str,
    /// Deliver `vector` to logical CPU `cpu` from now on; `false` when the
    /// chip cannot (no APIC ID, a destination the message cannot encode, an
    /// ITS command failure).
    pub retarget: fn(cookie: u64, vector: u8, cpu: usize) -> bool,
    /// Chip data (`irq_data::chip_data`), e.g. the entry's MMIO address.
    pub cookie: u64,
}

/// Per-vector `irq_desc` affinity state.
#[derive(Copy, Clone, Debug, Default)]
struct Desc {
    /// The chip's `irq_set_affinity`.
    retarget: Option<Retarget>,
    /// `irq_common_data.affinity`; `None` for a free vector.
    affinity: Option<CpuMask>,
    /// `irq_data_get_effective_affinity_mask`'s CPU (and the matrix entry
    /// it holds).
    effective: Option<u16>,
    /// `irq_common_data.node`; `None` is `NUMA_NO_NODE`.
    node: Option<u32>,
    /// `IRQD_AFFINITY_MANAGED`.
    managed: bool,
    /// The managed reservation (`irq_matrix_reserve_managed`), released
    /// with the descriptor.
    reserved: Option<CpuMask>,
    /// `IRQD_AFFINITY_SET`: an affinity was set explicitly and survives a
    /// shutdown / startup (`irq_setup_affinity` keeps it).
    affinity_set: bool,
    /// Allocated through an interrupt domain ([`irq_domain_alloc_desc`]):
    /// the vector's chip can take an affinity before startup
    /// (`irq_set_affinity_deactivated`).
    domain: bool,
    /// An SPI, whose chip takes the first CPU of a mask (`gic_set_affinity`),
    /// and which is no LPI in the ITS's counts.
    #[cfg(target_arch = "aarch64")]
    spi: bool,
    /// `irqd_is_started`.
    started: bool,
    /// `IRQD_MANAGED_SHUTDOWN`.
    managed_shutdown: bool,
}

const EMPTY_DESC: Desc = Desc {
    retarget: None,
    affinity: None,
    effective: None,
    node: None,
    managed: false,
    reserved: None,
    affinity_set: false,
    domain: false,
    #[cfg(target_arch = "aarch64")]
    spi: false,
    started: false,
    managed_shutdown: false,
};

/// The per-CPU half of Linux's `struct irq_matrix` (`struct cpumap`).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct CpuMap {
    /// `cm->allocated`: vectors delivered to this CPU, managed included.
    pub allocated: u16,
    /// `cm->managed`: managed reservations on this CPU.
    pub managed: u16,
    /// `cm->managed_allocated`: managed vectors delivered to this CPU.
    pub managed_allocated: u16,
}

impl CpuMap {
    /// `cm->available`: free vectors after managed reservations and
    /// unmanaged allocations.
    pub const fn available(&self) -> u16 {
        MATRIX_ALLOC_SIZE
            .saturating_sub(self.managed)
            .saturating_sub(self.allocated.saturating_sub(self.managed_allocated))
    }

    /// The ITS's per-CPU LPI count (`cpu_lpi_count`): the managed or the
    /// unmanaged one, by the kind of the vector being placed
    /// (`its_read_lpi_count`).
    pub const fn lpi_count(&self, managed: bool) -> u16 {
        if managed {
            self.managed_allocated
        } else {
            self.allocated.saturating_sub(self.managed_allocated)
        }
    }
}

struct Matrix {
    descs: [Desc; 256],
    maps: [CpuMap; MAX_CPUS],
}

static DESCS: IrqSafeSpinLock<Matrix> = IrqSafeSpinLock::new(Matrix {
    descs: [EMPTY_DESC; 256],
    maps: [CpuMap {
        allocated: 0,
        managed: 0,
        managed_allocated: 0,
    }; MAX_CPUS],
});

/// `irq_matrix_alloc_init`'s `matrix_bits - ...`: the device vectors one CPU
/// can hold (`m->alloc_end - m->alloc_start`, x86 `FIRST_EXTERNAL_VECTOR`
/// .. `FIRST_SYSTEM_VECTOR` without the system vectors in between).
pub const MATRIX_ALLOC_SIZE: u16 = {
    let mut n = 0u16;
    let mut v = crate::vector::ALLOC_BASE as u16;
    while v <= crate::vector::ALLOC_MAX as u16 {
        if crate::vector::allocatable(v as u8) {
            n += 1;
        }
        v += 1;
    }
    n
};

/// Per-vector thread-affinity generation (`IRQTF_AFFINITY`): bumped
/// whenever the vector's effective CPU may have changed.
static THREAD_GEN: [AtomicU32; 256] = [const { AtomicU32::new(0) }; 256];

/// `irq_set_thread_affinity(desc)`: tell the vector's handler tasks to
/// re-check where it is delivered.
fn irq_set_thread_affinity(vector: u8) {
    THREAD_GEN[usize::from(vector)].fetch_add(1, Ordering::Release);
}

/// The vector's thread-affinity generation; see [`crate::irq_thread`].
pub fn thread_affinity_generation(vector: u8) -> u32 {
    THREAD_GEN[usize::from(vector)].load(Ordering::Acquire)
}

impl Matrix {
    /// Move `vector`'s accounting to `cpu` (`irq_matrix_free` on the old
    /// CPU, `irq_matrix_alloc{,_managed}` on the new one).
    fn set_effective(&mut self, vector: u8, cpu: Option<usize>) {
        #[cfg(target_arch = "aarch64")]
        if self.descs[usize::from(vector)].spi {
            let cpu = cpu.and_then(|c| u16::try_from(c).ok());
            self.descs[usize::from(vector)].effective = cpu;
            return;
        }
        let managed = self.descs[usize::from(vector)].managed;
        if let Some(old) = self.descs[usize::from(vector)].effective {
            if let Some(cm) = self.maps.get_mut(usize::from(old)) {
                cm.allocated = cm.allocated.saturating_sub(1);
                if managed {
                    cm.managed_allocated = cm.managed_allocated.saturating_sub(1);
                }
            }
        }
        let new = cpu.and_then(|c| u16::try_from(c).ok());
        self.descs[usize::from(vector)].effective = new;
        if let Some(new) = new {
            if let Some(cm) = self.maps.get_mut(usize::from(new)) {
                cm.allocated = cm.allocated.saturating_add(1);
                if managed {
                    cm.managed_allocated = cm.managed_allocated.saturating_add(1);
                }
            }
        }
    }

    /// `irq_matrix_reserve_managed(m, msk)` / `irq_matrix_remove_managed`.
    fn reserve_managed(&mut self, mask: &CpuMask, reserve: bool) {
        for cpu in mask.iter() {
            if let Some(cm) = self.maps.get_mut(cpu) {
                cm.managed = if reserve {
                    cm.managed.saturating_add(1)
                } else {
                    cm.managed.saturating_sub(1)
                };
            }
        }
    }
}

/// `matrix_find_best_cpu(m, msk)`: the CPU of `msk` with the most available
/// vectors, the lowest-numbered on a tie (`cm->available <= maxavl` skips
/// equals); a CPU with none available is never chosen. The caller narrows
/// `msk` to the online CPUs (`if (!cm->online) continue`).
pub(crate) fn find_best_cpu(maps: &[CpuMap], msk: &CpuMask) -> Option<usize> {
    let mut best = None;
    let mut maxavl = 0u16;
    for cpu in msk.iter() {
        let Some(cm) = maps.get(cpu) else {
            continue;
        };
        let avl = cm.available();
        if avl <= maxavl {
            continue;
        }
        best = Some(cpu);
        maxavl = avl;
    }
    best
}

/// `matrix_find_best_cpu_managed(m, msk)`: the CPU of `msk` with the fewest
/// managed vectors delivered to it, the highest-numbered on a tie
/// (`cm->managed_allocated > allocated` skips only larger counts).
pub(crate) fn find_best_cpu_managed(maps: &[CpuMap], msk: &CpuMask) -> Option<usize> {
    let mut best = None;
    let mut allocated = u32::MAX;
    for cpu in msk.iter() {
        let Some(cm) = maps.get(cpu) else {
            continue;
        };
        if u32::from(cm.managed_allocated) > allocated {
            continue;
        }
        best = Some(cpu);
        allocated = u32::from(cm.managed_allocated);
    }
    best
}

/// `cpumask_pick_least_loaded(d, msk)` (`irq-gic-v3-its.c`): the CPU of
/// `msk` with the fewest LPIs of the vector's kind (`its_read_lpi_count`),
/// the lowest-numbered on a tie.
pub(crate) fn pick_least_loaded(maps: &[CpuMap], managed: bool, msk: &CpuMask) -> Option<usize> {
    let mut best = None;
    let mut count = u32::MAX;
    for cpu in msk.iter() {
        let Some(cm) = maps.get(cpu) else {
            continue;
        };
        let n = u32::from(cm.lpi_count(managed));
        if n < count {
            best = Some(cpu);
            count = n;
        }
    }
    best
}

/// `irq_matrix_allocated(vector_matrix)` for one CPU: the unmanaged device
/// vectors delivered to `cpu` (`cm->allocated - cm->managed_allocated`).
pub fn irq_matrix_allocated(cpu: usize) -> u16 {
    DESCS
        .lock()
        .maps
        .get(cpu)
        .map_or(0, |cm| cm.lpi_count(false))
}

/// `cpu`'s whole matrix entry.
pub fn irq_matrix_cpu(cpu: usize) -> CpuMap {
    DESCS.lock().maps.get(cpu).copied().unwrap_or_default()
}

/// `cpumask_of_node(node)` on this machine: the possible CPUs whose SRAT
/// proximity domain maps to `node`.
pub fn cpumask_of_node(node: u32) -> CpuMask {
    narf_lib::smp::possible_mask()
        .iter()
        .filter(|&cpu| narf_acpi::cpu_node(cpu as u32) == Some(node))
        .collect()
}

/// `cpu_online_mask` as device vectors see it: an x86 MSI or IOAPIC
/// destination without interrupt remapping is 8 bits, and Linux does not
/// bring a CPU it cannot name online (`x2apic_set_max_apicid(255)`); NARF
/// keeps such a CPU online for everything but device vectors.
pub fn irq_online_mask() -> CpuMask {
    let online = narf_lib::smp::online_bitmap();
    #[cfg(target_arch = "x86_64")]
    {
        online
            .iter()
            .filter(|&cpu| crate::msi_reaches_cpu(cpu))
            .collect()
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        online
    }
}

/// What one placement decision reads: Linux's `cpu_online_mask`,
/// `irq_default_affinity`, `cpumask_of_node(desc node)` and the vector
/// matrix. Passed in so a synthetic multi-node machine can be tested.
#[derive(Debug)]
pub(crate) struct Placement<'a> {
    pub online: CpuMask,
    pub default: CpuMask,
    pub node_mask: Option<CpuMask>,
    pub maps: &'a [CpuMap],
}

/// [`startup_choice`]'s answer.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum Choice {
    /// Deliver to `cpu`; the descriptor's affinity becomes `affinity`,
    /// `IRQD_AFFINITY_SET` is cleared when `clear_set`, and `broken` is the
    /// "Affinity broken due to vector space exhaustion" case.
    Cpu {
        cpu: usize,
        affinity: CpuMask,
        clear_set: bool,
        broken: bool,
    },
    /// `IRQ_STARTUP_ABORT`: a managed vector without an online CPU in its
    /// mask stays shut down.
    ManagedShutdown,
}

/// `irq_setup_affinity(desc)`'s mask: a user-set (`IRQD_AFFINITY_SET`)
/// affinity that still has an online CPU, else `irq_default_affinity` (and
/// the user setting is dropped); ∩ online, every online CPU if that is
/// empty; narrowed to the node's CPUs when they intersect. Returns the mask
/// and whether `IRQD_AFFINITY_SET` is cleared.
pub(crate) fn irq_setup_affinity_mask(
    affinity: &CpuMask,
    affinity_set: bool,
    p: &Placement<'_>,
) -> (CpuMask, bool) {
    let mut set = p.default;
    let mut clear_set = false;
    if affinity_set {
        if affinity.intersects(&p.online) {
            set = *affinity;
        } else {
            clear_set = true;
        }
    }
    let mut mask = p.online & set;
    if mask.is_empty() {
        mask = p.online;
    }
    if let Some(node) = p.node_mask {
        // Make sure at least one of the cpus in nodemask is online.
        if mask.intersects(&node) {
            mask &= node;
        }
    }
    (mask, clear_set)
}

/// x86 `assign_irq_vector_any_locked`: the affinity ∩ the node, the
/// affinity, the node, then every online CPU, each by
/// `matrix_find_best_cpu` on its online CPUs.
#[cfg_attr(target_arch = "aarch64", allow(dead_code))]
pub(crate) fn assign_irq_vector_any(affinity: &CpuMask, p: &Placement<'_>) -> Option<usize> {
    let best = |m: CpuMask| find_best_cpu(p.maps, &(m & p.online));
    if let Some(node) = p.node_mask {
        if let Some(cpu) = best(node & *affinity) {
            return Some(cpu);
        }
    }
    if let Some(cpu) = best(*affinity) {
        return Some(cpu);
    }
    if let Some(node) = p.node_mask {
        if let Some(cpu) = best(node) {
            return Some(cpu);
        }
    }
    best(p.online)
}

/// `irq_startup`'s placement for a descriptor that is not started:
/// `__irq_startup_managed` + the managed activation for a managed vector,
/// `irq_setup_affinity` + the vector domain's activation for an unmanaged
/// one.
pub(crate) fn startup_choice(
    affinity: &CpuMask,
    managed: bool,
    affinity_set: bool,
    p: &Placement<'_>,
) -> Result<Choice, AffinityError> {
    if managed {
        let usable = *affinity & p.online;
        if usable.is_empty() {
            return Ok(Choice::ManagedShutdown);
        }
        // x86 `assign_managed_vector` / ITS managed `its_select_cpu`.
        #[cfg(target_arch = "aarch64")]
        let cpu = pick_least_loaded(p.maps, true, &usable);
        #[cfg(not(target_arch = "aarch64"))]
        let cpu = find_best_cpu_managed(p.maps, &usable);
        let cpu = cpu.ok_or(AffinityError::NoSpace)?;
        return Ok(Choice::Cpu {
            cpu,
            affinity: *affinity,
            clear_set: false,
            broken: false,
        });
    }
    let (mask, clear_set) = irq_setup_affinity_mask(affinity, affinity_set, p);
    #[cfg(target_arch = "aarch64")]
    {
        // `its_irq_domain_activate` then `its_set_affinity(mask)`:
        // `its_select_cpu` takes the least-loaded CPU of the mask, the
        // online mask as the last resort.
        let cpu = pick_least_loaded(p.maps, false, &(mask & p.online))
            .or_else(|| pick_least_loaded(p.maps, false, &p.online))
            .ok_or(AffinityError::NoOnlineCpu)?;
        Ok(Choice::Cpu {
            cpu,
            affinity: mask,
            clear_set,
            broken: false,
        })
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        // `IRQCHIP_AFFINITY_PRE_STARTUP`: `irq_setup_affinity` →
        // `apic_set_affinity` → `assign_vector_locked(mask ∩ online)`; when
        // that has no room, activation's `activate_reserved` →
        // `assign_irq_vector_any_locked` on the old affinity, which then may
        // not contain the effective CPU.
        if let Some(cpu) = find_best_cpu(p.maps, &(mask & p.online)) {
            return Ok(Choice::Cpu {
                cpu,
                affinity: mask,
                clear_set,
                broken: false,
            });
        }
        let old = if clear_set || !affinity_set {
            p.default
        } else {
            *affinity
        };
        let cpu = assign_irq_vector_any(&old, p).ok_or(AffinityError::NoSpace)?;
        Ok(Choice::Cpu {
            cpu,
            affinity: old,
            clear_set,
            broken: !old.contains(cpu),
        })
    }
}

/// `irq_setup_affinity` for an SPI, and `gic_set_affinity`: `cpumask_any_and` of
/// the mask and the online CPUs, which is the first one.
#[cfg(target_arch = "aarch64")]
fn spi_choice(
    affinity: &CpuMask,
    affinity_set: bool,
    p: &Placement<'_>,
) -> Result<Choice, AffinityError> {
    let (mask, clear_set) = irq_setup_affinity_mask(affinity, affinity_set, p);
    let cpu = (mask & p.online)
        .first()
        .ok_or(AffinityError::NoOnlineCpu)?;
    Ok(Choice::Cpu {
        cpu,
        affinity: mask,
        clear_set,
        broken: false,
    })
}

/// The chip's CPU choice for a move of a started vector to the online CPUs
/// `usable`; `Ok(None)` keeps the current target.
///
/// x86_64 `apic_set_affinity`: unmanaged `assign_vector_locked` keeps a
/// vector whose current CPU is online and in the mask, else
/// `irq_matrix_alloc` picks the CPU with the most available vectors
/// (`matrix_find_best_cpu`, `-ENOSPC` when none has one); managed
/// `assign_managed_vector` searches `usable` ∩ its managed mask with
/// `matrix_find_best_cpu_managed`, keeping a current CPU in it.
///
/// aarch64 `its_set_affinity` → `its_select_cpu`: the event's own LPI is
/// uncounted first (`its_dec_lpi_count`), then the least-loaded CPU of the
/// mask is picked (`cpumask_pick_least_loaded`, lowest on a tie), so a
/// vector can move off a CPU that is in the mask; the same CPU means no
/// MOVI. An SPI goes to the first CPU of the mask (`gic_set_affinity`).
fn choose_cpu(m: &Matrix, vector: u8, usable: &CpuMask) -> Result<Option<usize>, AffinityError> {
    let d = &m.descs[usize::from(vector)];
    let current = d.effective.map(usize::from);
    #[cfg(target_arch = "aarch64")]
    {
        if d.spi {
            let cpu = usable.first().ok_or(AffinityError::NoOnlineCpu)?;
            return Ok((Some(cpu) != current).then_some(cpu));
        }
        let mut best = None;
        let mut count = u32::MAX;
        for cpu in usable.iter() {
            let Some(cm) = m.maps.get(cpu) else {
                continue;
            };
            let mut n = u32::from(cm.lpi_count(d.managed));
            if Some(cpu) == current {
                n = n.saturating_sub(1);
            }
            if n < count {
                best = Some(cpu);
                count = n;
            }
        }
        let cpu = best.ok_or(AffinityError::NoOnlineCpu)?;
        Ok((Some(cpu) != current).then_some(cpu))
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        if d.managed {
            let search = *usable & d.affinity.unwrap_or(CpuMask::EMPTY);
            if current.is_some_and(|c| search.contains(c)) {
                return Ok(None);
            }
            if search.is_empty() {
                return Err(AffinityError::NoOnlineCpu);
            }
            return find_best_cpu_managed(&m.maps, &search)
                .map(Some)
                .ok_or(AffinityError::NoSpace);
        }
        if current.is_some_and(|c| usable.contains(c)) {
            return Ok(None);
        }
        find_best_cpu(&m.maps, usable)
            .map(Some)
            .ok_or(AffinityError::NoSpace)
    }
}

/// `irq_do_set_affinity(data, mask, false)` on a started vector with a chip
/// hook: the chip picks a CPU of `mask` ∩ `online` and moves the vector
/// there, the mask becomes the affinity (`IRQ_SET_MASK_OK`), and the
/// handler threads are told (`irq_set_thread_affinity`).
fn irq_do_set_affinity(
    m: &mut Matrix,
    vector: u8,
    mask: &CpuMask,
    online: &CpuMask,
) -> Result<(), AffinityError> {
    let retarget = m.descs[usize::from(vector)]
        .retarget
        .ok_or(AffinityError::NotSettable)?;
    let usable = *mask & *online;
    if usable.is_empty() {
        return Err(AffinityError::NoOnlineCpu);
    }
    if let Some(cpu) = choose_cpu(m, vector, &usable)? {
        if !(retarget.retarget)(retarget.cookie, vector, cpu) {
            return Err(AffinityError::Chip);
        }
        m.set_effective(vector, Some(cpu));
    }
    m.descs[usize::from(vector)].affinity = Some(*mask);
    irq_set_thread_affinity(vector);
    Ok(())
}

/// `irq_set_affinity_locked(data, mask, false)`.
fn irq_set_affinity_locked(
    m: &mut Matrix,
    vector: u8,
    mask: &CpuMask,
    online: &CpuMask,
) -> Result<(), AffinityError> {
    let d = m.descs[usize::from(vector)];
    if !can_set_affinity(&d) {
        return Err(AffinityError::NotSettable);
    }
    let r = if !d.started && !d.managed_shutdown {
        // `irq_set_affinity_deactivated`: a domain vector not started yet
        // only stores the mask; startup honours it.
        m.descs[usize::from(vector)].affinity = Some(*mask);
        Ok(())
    } else if d.managed_shutdown {
        // Shut down and masked: the stored managed mask is applied when a
        // CPU of it comes back (`irq_restore_affinity_of_irq`).
        if mask.intersects(online) {
            Ok(())
        } else {
            Err(AffinityError::NoOnlineCpu)
        }
    } else {
        irq_do_set_affinity(m, vector, mask, online)
    };
    m.descs[usize::from(vector)].affinity_set = true;
    r
}

/// Install the chip hook of a vector whose message the caller programmed
/// for `cpu` itself, outside [`irq_startup`] (fixtures, and chips whose
/// message the core does not compose). The vector counts as started on
/// `cpu`.
pub fn set_retarget(vector: u8, retarget: Retarget, cpu: usize) {
    let mut m = DESCS.lock();
    m.descs[usize::from(vector)].retarget = Some(retarget);
    m.descs[usize::from(vector)].started = true;
    m.descs[usize::from(vector)].managed_shutdown = false;
    m.set_effective(vector, Some(cpu));
    drop(m);
    irq_set_thread_affinity(vector);
}

/// Drop `vector`'s chip hook (its entry was torn down); the matrix stops
/// counting it (`irq_matrix_free`). Same as [`irq_shutdown`].
pub fn clear_retarget(vector: u8) {
    irq_shutdown(vector);
}

/// `__irq_domain_alloc_irqs(.., node, .., affinity)` for an allocated
/// vector the bus is about to program as a device's MSI / MSI-X:
/// `desc_smp_init(desc, node, affinity)` (the given affinity, else
/// `irq_default_affinity`), `IRQD_AFFINITY_MANAGED` for a managed one and
/// its per-CPU reservation (x86 `reserve_managed_vector`); an unmanaged
/// vector only reserves (`reserve_irq_vector`): no CPU is chosen until
/// [`irq_startup`].
///
/// A descriptor already allocated through a domain keeps its state (the
/// same vector programmed again, e.g. after a reset).
pub fn irq_domain_alloc_desc(
    vector: u8,
    node: Option<u32>,
    affinity: Option<&IrqAffinityDesc>,
) -> Result<(), AffinityError> {
    if !crate::vector::is_allocated(vector) {
        return Err(AffinityError::NoVector);
    }
    let default = irq_default_affinity();
    let mut m = DESCS.lock();
    if m.descs[usize::from(vector)].domain {
        return Ok(());
    }
    let managed = affinity.is_some_and(|a| a.is_managed);
    let mask = affinity.map_or(default, |a| a.mask);
    if managed {
        m.reserve_managed(&mask, true);
    }
    let d = &mut m.descs[usize::from(vector)];
    d.domain = true;
    d.node = node;
    d.affinity = Some(mask);
    d.managed = managed;
    d.reserved = managed.then_some(mask);
    d.affinity_set = false;
    Ok(())
}

/// [`irq_domain_alloc_desc`] for an SPI (`gic_irq_domain_alloc`), whose vector is
/// reserved and new: no NUMA node, the default affinity, and a chip that picks
/// its CPU differently from the ITS.
#[cfg(target_arch = "aarch64")]
pub(crate) fn irq_domain_alloc_spi(vector: u8) -> Result<(), AffinityError> {
    irq_domain_alloc_desc(vector, None, None)?;
    DESCS.lock().descs[usize::from(vector)].spi = true;
    Ok(())
}

/// What [`irq_startup`] did.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Startup {
    /// Delivered to this logical CPU.
    Cpu(usize),
    /// A managed vector with no online CPU in its mask: programmed masked,
    /// started when a CPU of the mask comes online.
    ManagedShutdown,
}

/// The chip half of [`irq_startup`]: program the vector's message for
/// `cpu`, masked when `masked` (a managed shutdown), and return the hook
/// that moves it later (`None`: it cannot be moved, e.g. the second vector
/// of a multi-message MSI block without remapping).
pub type StartupChip<'a> =
    &'a mut dyn FnMut(usize, bool) -> Result<Option<Retarget>, AffinityError>;

/// `irq_startup(desc, IRQ_RESEND, IRQ_START_COND)` for a vector set up by
/// [`irq_domain_alloc_desc`]: choose the CPU (see the module documentation)
/// and have `chip` program the message for it, under the descriptor lock
/// as Linux holds `desc->lock` / `vector_lock`. The CPU is accounted in the
/// matrix and becomes the effective affinity; the handler threads are told.
///
/// A started vector is programmed again for the CPU it already has (a
/// message restored after a reset or power loss), without a new choice.
pub fn irq_startup(vector: u8, chip: StartupChip<'_>) -> Result<Startup, AffinityError> {
    if !crate::vector::is_allocated(vector) {
        return Err(AffinityError::NoVector);
    }
    let online = irq_online_mask();
    let default = irq_default_affinity();
    let node = DESCS.lock().descs[usize::from(vector)].node;
    let node_mask = node.map(cpumask_of_node);
    let mut m = DESCS.lock();
    let d = m.descs[usize::from(vector)];
    if d.started {
        if let Some(cpu) = d.effective.map(usize::from) {
            let hook = chip(cpu, false)?;
            m.descs[usize::from(vector)].retarget = hook;
            return Ok(Startup::Cpu(cpu));
        }
    }
    let affinity = d.affinity.unwrap_or(default);
    let choice = {
        let p = Placement {
            online,
            default,
            node_mask,
            maps: &m.maps,
        };
        #[cfg(target_arch = "aarch64")]
        let choice = if d.spi {
            spi_choice(&affinity, d.affinity_set, &p)
        } else {
            startup_choice(&affinity, d.managed, d.affinity_set, &p)
        };
        #[cfg(not(target_arch = "aarch64"))]
        let choice = startup_choice(&affinity, d.managed, d.affinity_set, &p);
        choice?
    };
    match choice {
        Choice::ManagedShutdown => {
            // `irq_startup` returns `IRQ_STARTUP_ABORT` and leaves the
            // vector shut down; the activation aimed it at a CPU but it
            // stays masked (`vector_assign_managed_shutdown`).
            let cpu = online.first().unwrap_or(0);
            let hook = chip(cpu, true)?;
            let desc = &mut m.descs[usize::from(vector)];
            desc.retarget = hook;
            desc.managed_shutdown = true;
            desc.started = false;
            Ok(Startup::ManagedShutdown)
        }
        Choice::Cpu {
            cpu,
            affinity,
            clear_set,
            broken,
        } => {
            let hook = chip(cpu, false)?;
            m.set_effective(vector, Some(cpu));
            let desc = &mut m.descs[usize::from(vector)];
            desc.retarget = hook;
            desc.affinity = Some(affinity);
            desc.started = true;
            desc.managed_shutdown = false;
            if clear_set {
                desc.affinity_set = false;
            }
            drop(m);
            irq_set_thread_affinity(vector);
            if broken {
                use core::fmt::Write as _;
                let _ = writeln!(
                    narf_console::Writer,
                    "irq {vector}: Affinity broken due to vector space exhaustion."
                );
            }
            Ok(Startup::Cpu(cpu))
        }
    }
}

/// Start a domain vector the chip cannot aim on its own on `cpu`: the
/// second and later vectors of a multi-message MSI block without interrupt
/// remapping, which share the first vector's address and so its CPU. The
/// vector is accounted on `cpu` and cannot be moved.
pub fn irq_startup_fixed(vector: u8, cpu: usize) {
    let mut m = DESCS.lock();
    m.set_effective(vector, Some(cpu));
    let d = &mut m.descs[usize::from(vector)];
    d.retarget = None;
    d.started = true;
    d.managed_shutdown = false;
    drop(m);
    irq_set_thread_affinity(vector);
}

/// `irq_shutdown(desc)` + deactivation: the vector stops being delivered
/// (its CPU leaves the matrix, the chip hook goes); its affinity,
/// `IRQD_AFFINITY_SET`, node and managed state stay for the next
/// [`irq_startup`].
pub fn irq_shutdown(vector: u8) {
    let mut m = DESCS.lock();
    m.set_effective(vector, None);
    let d = &mut m.descs[usize::from(vector)];
    d.retarget = None;
    d.started = false;
    d.managed_shutdown = false;
}

/// `irq_set_affinity(irq, cpumask)` (`__irq_set_affinity(irq, mask, false)`
/// → `irq_set_affinity_locked` → `irq_do_set_affinity`): the mask is
/// narrowed to the online CPUs, the chip picks one of them from the vector
/// matrix ([`choose_cpu`]) and moves the vector there, and the mask becomes
/// the vector's affinity; `IRQD_AFFINITY_SET` is set, so a later startup
/// keeps it. A vector allocated through a domain but not started only
/// stores the mask. `-EINVAL` for a free vector, one whose chip cannot set
/// affinity, or a mask with no online CPU; `-ENOSPC` when no CPU of the
/// mask has a free vector; `-EIO` when the chip fails.
pub fn irq_set_affinity(vector: u8, mask: &CpuMask) -> Result<(), AffinityError> {
    if !crate::vector::is_allocated(vector) {
        return Err(AffinityError::NoVector);
    }
    let online = irq_online_mask();
    // One descriptor lock across choice, move and accounting, as
    // `irq_set_affinity_locked` holds `desc->lock` (and x86 `vector_lock`).
    let mut m = DESCS.lock();
    irq_set_affinity_locked(&mut m, vector, mask, &online)
}

/// `irq_set_affinity_and_hint(irq, m)` (`__irq_apply_affinity_hint(irq, m,
/// true)`; `irq_set_affinity_hint` is its deprecated name): the hint is
/// recorded, then a non-`None` mask is applied as the affinity; as in
/// Linux, an affinity that cannot be applied does not fail the call.
pub fn irq_set_affinity_and_hint(vector: u8, mask: Option<&CpuMask>) -> Result<(), AffinityError> {
    irq_update_affinity_hint(vector, mask)?;
    if let Some(mask) = mask {
        let _ = irq_set_affinity(vector, mask);
    }
    Ok(())
}

/// `irq_set_affinity_hint` (deprecated alias of [`irq_set_affinity_and_hint`]).
pub fn irq_set_affinity_hint(vector: u8, mask: Option<&CpuMask>) -> Result<(), AffinityError> {
    irq_set_affinity_and_hint(vector, mask)
}

/// `irq_get_affinity_mask(irq)` / `/proc/irq/N/smp_affinity`: the mask set
/// by [`irq_set_affinity`] or [`irq_startup`], the one the descriptor was
/// allocated with before, every CPU for a free vector.
pub fn irq_get_affinity(vector: u8) -> CpuMask {
    DESCS.lock().descs[usize::from(vector)]
        .affinity
        .unwrap_or(CpuMask::FULL)
}

/// `irq_data_get_effective_affinity_mask`'s CPU: where the vector is
/// delivered, if a chip recorded it.
pub fn irq_effective_cpu(vector: u8) -> Option<usize> {
    DESCS.lock().descs[usize::from(vector)]
        .effective
        .map(usize::from)
}

/// `irq_desc_get_node(desc)`: the descriptor's NUMA node, `None` for
/// `NUMA_NO_NODE`.
pub fn irq_desc_get_node(vector: u8) -> Option<u32> {
    DESCS.lock().descs[usize::from(vector)].node
}

/// `irqd_affinity_is_managed`.
pub fn irqd_affinity_is_managed(vector: u8) -> bool {
    DESCS.lock().descs[usize::from(vector)].managed
}

/// `irqd_has_set(IRQD_AFFINITY_SET)`.
pub fn irqd_affinity_was_set(vector: u8) -> bool {
    DESCS.lock().descs[usize::from(vector)].affinity_set
}

/// `irqd_is_managed_and_shutdown`.
pub fn irqd_is_managed_and_shutdown(vector: u8) -> bool {
    DESCS.lock().descs[usize::from(vector)].managed_shutdown
}

/// `irqd_is_started`.
pub fn irqd_is_started(vector: u8) -> bool {
    DESCS.lock().descs[usize::from(vector)].started
}

/// `irq_default_affinity`: the mask a new descriptor starts with
/// (`desc_smp_init`). Every CPU, or the `irqaffinity=` command line list
/// with the boot CPU added (`irq_affinity_setup`), until
/// `/proc/irq/default_smp_affinity` is written.
static DEFAULT_AFFINITY: AtomicCpuMask = AtomicCpuMask::from_mask(CpuMask::FULL);
/// `irq_default_affinity` has been set up from the command line.
static DEFAULT_INIT: AtomicBool = AtomicBool::new(false);

/// `irq_affinity_setup(str)` + `init_irq_default_affinity`: `cpulist_parse`
/// of the `irqaffinity=` value, the boot CPU added ("We don't want to end
/// up with bugreports caused by random commandline masks"); without the
/// parameter, every CPU.
///
/// `cpulist_parse` stops at the first bad region, keeping the ones before;
/// NARF's parser is all-or-nothing, so a bad list is the empty one (the
/// boot CPU alone), which is also what Linux gets from a list that is bad
/// from its first region.
pub fn irq_affinity_setup(value: Option<&str>) -> CpuMask {
    match value {
        None => CpuMask::FULL,
        Some(list) => {
            CpuMask::parse_list(list, MAX_CPUS).unwrap_or(CpuMask::EMPTY) | CpuMask::single(0)
        }
    }
}

fn init_irq_default_affinity() {
    if DEFAULT_INIT.load(Ordering::Acquire) {
        return;
    }
    let mask = irq_affinity_setup(narf_boot::args().value("irqaffinity"));
    if DEFAULT_INIT
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_ok()
    {
        DEFAULT_AFFINITY.store(&mask, Ordering::Release);
    }
}

/// `irq_default_affinity`.
pub fn irq_default_affinity() -> CpuMask {
    init_irq_default_affinity();
    DEFAULT_AFFINITY.load(Ordering::Acquire)
}

/// `default_affinity_write`: at least one online CPU must stay targeted
/// (`-EINVAL` otherwise).
pub fn set_irq_default_affinity(mask: &CpuMask) -> Result<(), AffinityError> {
    if !mask.intersects(&narf_lib::smp::online_bitmap()) {
        return Err(AffinityError::NoOnlineCpu);
    }
    init_irq_default_affinity();
    DEFAULT_AFFINITY.store(mask, Ordering::Release);
    Ok(())
}

/// `__irq_can_set_affinity(desc)`: the chip can move the vector — it has a
/// hook, or it is a domain vector not started yet (the mask is stored for
/// startup).
fn can_set_affinity(d: &Desc) -> bool {
    d.retarget.is_some() || (d.domain && !d.started && !d.managed_shutdown)
}

/// `irq_can_set_affinity_usr(irq)`: an allocated vector whose chip can move
/// it and that is not managed (NARF has no `IRQF_NOBALANCING` or per-CPU
/// device vectors). `/proc/irq/N/smp_affinity` is 0644 and writable only
/// then; otherwise 0444 and `-EPERM` (`write_irq_affinity`).
pub fn irq_can_set_affinity_usr(vector: u8) -> bool {
    if !crate::vector::is_allocated(vector) {
        return false;
    }
    let m = DESCS.lock();
    let d = &m.descs[usize::from(vector)];
    can_set_affinity(d) && !d.managed
}

/// `desc_smp_init(desc, node, NULL)` for a freshly allocated vector: its
/// affinity starts as `irq_default_affinity`, no node.
pub(crate) fn desc_init(vector: u8) {
    let default = irq_default_affinity();
    let mut m = DESCS.lock();
    m.set_effective(vector, None);
    m.descs[usize::from(vector)] = Desc {
        affinity: Some(default),
        ..EMPTY_DESC
    };
}

/// The vector's descriptor goes away with it: its CPU and any managed
/// reservation leave the matrix (`x86_vector_free_irqs`).
pub(crate) fn forget(vector: u8) {
    HINTS.lock()[usize::from(vector)] = None;
    let mut m = DESCS.lock();
    m.set_effective(vector, None);
    if let Some(reserved) = m.descs[usize::from(vector)].reserved {
        m.reserve_managed(&reserved, false);
    }
    m.descs[usize::from(vector)] = Desc::default();
    drop(m);
    irq_set_thread_affinity(vector);
}

/// One vector [`irq_migrate_all_off_cpu`] moved or shut down.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Migrated {
    /// The vector.
    pub vector: u8,
    /// Where it goes now; `None` for a managed vector shut down or one the
    /// chip failed to move.
    pub cpu: Option<usize>,
    /// `migrate_one_irq`'s `brokeaff`: no CPU of its affinity was left.
    pub broken: bool,
    /// The move failed with this error ("set affinity failed").
    pub error: Option<AffinityError>,
}

/// `migrate_one_irq(desc)` against the CPUs `online` (the dying CPU already
/// removed).
fn migrate_one_irq(m: &mut Matrix, vector: u8, dying: usize, online: &CpuMask) -> Option<Migrated> {
    let d = m.descs[usize::from(vector)];
    // irq_needs_fixup: started and delivered to the dying CPU, with a chip
    // that can move it ("Unable to migrate away" otherwise).
    if !d.started || d.effective.map(usize::from) != Some(dying) {
        return None;
    }
    d.retarget?;
    let mut affinity = d.affinity.unwrap_or(CpuMask::FULL);
    let mut broken = false;
    if !affinity.intersects(online) {
        // If the interrupt is managed, then shut it down and leave the
        // affinity untouched.
        if d.managed {
            if let Some(hw) = crate::dispatch::hw_mask(vector) {
                (hw.mask)(hw.cookie, true);
            }
            m.set_effective(vector, None);
            let desc = &mut m.descs[usize::from(vector)];
            desc.started = false;
            desc.managed_shutdown = true;
            irq_set_thread_affinity(vector);
            return Some(Migrated {
                vector,
                cpu: None,
                broken: false,
                error: None,
            });
        }
        affinity = *online;
        broken = true;
    }
    let mut r = irq_do_set_affinity(m, vector, &affinity, online);
    // If there are online CPUs in the affinity mask, but they have no
    // vectors left to make the migration work, try to break the affinity
    // by migrating to any online CPU.
    if r == Err(AffinityError::NoSpace) && !d.managed && affinity != *online {
        affinity = *online;
        broken = true;
        r = irq_do_set_affinity(m, vector, &affinity, online);
    }
    let error = r.err();
    Some(Migrated {
        vector,
        cpu: m.descs[usize::from(vector)].effective.map(usize::from),
        broken: broken && error.is_none(),
        error,
    })
}

/// [`migrate_one_irq`] for one vector while `dying` is still online.
#[doc(hidden)]
pub fn __test_migrate_one_irq(vector: u8, dying: usize) -> Option<Migrated> {
    let online = irq_online_mask().without(dying);
    migrate_one_irq(&mut DESCS.lock(), vector, dying, &online)
}

/// `irq_migrate_all_off_this_cpu()` for `cpu`, which is going offline: every
/// started vector delivered to it moves to a CPU of its affinity that stays
/// online (any online CPU when none is left, "affinity broken"), and a
/// managed vector whose whole mask is offline is masked and shut down until
/// [`irq_affinity_online_cpu`]. The handler tasks of each vector moved are
/// re-pinned with it ([`crate::irq_thread::follow_vectors`]), as Linux's
/// scheduler moves irq threads off a dying CPU.
///
/// Linux runs this on the dying CPU after it left `cpu_online_mask`; NARF
/// runs it from the CPU stopping `cpu`, before `cpu` stops taking
/// interrupts.
pub fn irq_migrate_all_off_cpu(cpu: usize) -> alloc::vec::Vec<Migrated> {
    use core::fmt::Write as _;
    let online = irq_online_mask().without(cpu);
    let mut moved = alloc::vec::Vec::new();
    for v in 0..=u8::MAX {
        if !crate::vector::allocatable(v) || !crate::vector::is_allocated(v) {
            continue;
        }
        let mig = migrate_one_irq(&mut DESCS.lock(), v, cpu, &online);
        let Some(mig) = mig else {
            continue;
        };
        if let Some(e) = mig.error {
            let _ = writeln!(
                narf_console::Writer,
                "IRQ{v}: set affinity failed({}).",
                -e.errno()
            );
        } else if mig.broken {
            let _ = writeln!(
                narf_console::Writer,
                "IRQ {v}: no longer affine to CPU{cpu}"
            );
        }
        moved.push(mig);
    }
    let vectors: alloc::vec::Vec<u8> = moved.iter().map(|m| m.vector).collect();
    crate::irq_thread::follow_vectors(&vectors);
    moved
}

/// `irq_affinity_online_cpu(cpu)` → `irq_restore_affinity_of_irq`: every
/// managed vector whose mask holds the CPU that came online and that was
/// shut down starts again (`irq_startup_managed`: the chip moves it to the
/// CPU of its mask with the fewest managed vectors, then it is unmasked
/// unless it is disabled). A started managed vector stays where it is.
pub fn irq_affinity_online_cpu(cpu: usize) -> alloc::vec::Vec<u8> {
    let online = irq_online_mask().with(cpu);
    let mut started = alloc::vec::Vec::new();
    for v in 0..=u8::MAX {
        if !crate::vector::allocatable(v) || !crate::vector::is_allocated(v) {
            continue;
        }
        let mut m = DESCS.lock();
        let d = m.descs[usize::from(v)];
        let Some(retarget) = d.retarget else {
            continue;
        };
        let affinity = d.affinity.unwrap_or(CpuMask::EMPTY);
        if !d.managed || !d.managed_shutdown || !affinity.contains(cpu) {
            continue;
        }
        let usable = affinity & online;
        #[cfg(target_arch = "aarch64")]
        let target = pick_least_loaded(&m.maps, true, &usable);
        #[cfg(not(target_arch = "aarch64"))]
        let target = find_best_cpu_managed(&m.maps, &usable);
        let Some(target) = target else {
            continue;
        };
        if !(retarget.retarget)(retarget.cookie, v, target) {
            continue;
        }
        m.set_effective(v, Some(target));
        let desc = &mut m.descs[usize::from(v)];
        desc.started = true;
        desc.managed_shutdown = false;
        drop(m);
        if !crate::dispatch::is_masked(v) {
            if let Some(hw) = crate::dispatch::hw_mask(v) {
                (hw.mask)(hw.cookie, false);
            }
        }
        irq_set_thread_affinity(v);
        started.push(v);
    }
    crate::irq_thread::follow_vectors(&started);
    started
}

/// `/proc/irq/<n>/` (`register_irq_proc` / `unregister_irq_proc`), which
/// procfs installs at `init_irq_proc` time. Zero until then.
static PROC_REGISTER: AtomicUsize = AtomicUsize::new(0);
static PROC_UNREGISTER: AtomicUsize = AtomicUsize::new(0);
/// Vectors whose `/proc/irq/<n>` exists (`desc->dir`).
static PROC_DIRS: [AtomicU64; 4] = [const { AtomicU64::new(0) }; 4];

/// `init_irq_proc`: install procfs's `register_irq_proc` /
/// `unregister_irq_proc` and register every descriptor that already
/// exists. From then on [`crate::vector`] registers each new descriptor and
/// unregisters it when freed.
pub fn set_irq_proc_hooks(register: fn(u8), unregister: fn(u8)) {
    PROC_REGISTER.store(register as usize, Ordering::Release);
    PROC_UNREGISTER.store(unregister as usize, Ordering::Release);
    for v in 0..=u8::MAX {
        if crate::vector::allocatable(v) && crate::vector::is_allocated(v) {
            register_irq_proc(v);
        }
    }
}

/// `register_irq_proc(irq, desc)`: once per descriptor (`if (desc->dir)
/// return`).
pub(crate) fn register_irq_proc(vector: u8) {
    let f = PROC_REGISTER.load(Ordering::Acquire);
    if f == 0 {
        return;
    }
    let (w, bit) = (usize::from(vector >> 6), 1u64 << (vector & 63));
    if PROC_DIRS[w].fetch_or(bit, Ordering::AcqRel) & bit != 0 {
        return;
    }
    // SAFETY: only `set_irq_proc_hooks` stores this cell, from a `fn(u8)`.
    let f: fn(u8) = unsafe { core::mem::transmute(f) };
    f(vector);
}

/// `unregister_irq_proc(irq, desc)`: only a registered directory.
pub(crate) fn unregister_irq_proc(vector: u8) {
    let f = PROC_UNREGISTER.load(Ordering::Acquire);
    let (w, bit) = (usize::from(vector >> 6), 1u64 << (vector & 63));
    if f == 0 || PROC_DIRS[w].fetch_and(!bit, Ordering::AcqRel) & bit == 0 {
        return;
    }
    // SAFETY: only `set_irq_proc_hooks` stores this cell, from a `fn(u8)`.
    let f: fn(u8) = unsafe { core::mem::transmute(f) };
    f(vector);
}
