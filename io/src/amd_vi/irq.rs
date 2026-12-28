// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Related Linux source (v7.4-rc5): drivers/iommu/amd/iommu.c
//   (alloc_irq_table, set_dte_irq_entry, alloc_irq_index, modify_irte,
//   modify_irte_ga, iommu_flush_irt_and_complete), drivers/iommu/amd/init.c
//   (amd_iommu_resume).

//! AMD-Vi interrupt remapping tables: one 512-entry table per alias
//! requester ID, shared by every requester that aliases to it, hooked into
//! their DTEs on first use. Entry encoding lives with the
//! [`IrChip`](narf_interrupts::x86_64::remap::IrChip) in
//! `crate::irq_remap::amd`; this half owns the memory and the
//! invalidations.

use core::sync::atomic::{fence, Ordering};

use super::{
    cmd_inv_dte, cmd_inv_irt, disable_unit, enable_unit, ptr8, AmdVi, Block, BringUpError, IrMode,
    IrqTable, DTE_IRQ_MASK, DTE_IRQ_PHYS_ADDR_MASK, DTE_IRQ_REMAP_ENABLE, DTE_IRQ_REMAP_INTCTL,
    DTE_IRQ_TABLE_LEN, DTE_SIZE, IRQ_TABLE_ENTRIES,
};
use crate::IoError;

/// Table indexes kept for IOAPIC pins, pin `n` at index `n` (Linux
/// `irq_remapping_alloc` keeps the first 32 of an IOAPIC's table:
/// `table->min_index = 32`).
const IOAPIC_INDEXES: u32 = 32;

/// Why an entry could not be reserved.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum IrqAllocError {
    /// Remapping is off, or no unit covers the requester.
    NoUnit,
    /// No free (aligned) run, or the requested index is taken.
    NoSpace,
    /// The table or its DTE hook-up failed.
    Hardware,
}

impl AmdVi {
    /// The interrupt-remapping mode the units run.
    pub fn ir_mode(&self) -> IrMode {
        self.ir
    }

    /// Requester ID of IVHD special device `kind`
    /// ([`super::ivrs::IVHD_SPECIAL_IOAPIC`] / `_HPET`) number `handle`.
    pub fn special_devid(&self, kind: u8, handle: u8) -> Option<u16> {
        self.specials
            .iter()
            .find(|s| s.0 == kind && s.1 == handle)
            .map(|s| s.2)
    }

    /// Physical base of the interrupt table `devid` uses, once hooked in.
    pub fn irq_table_phys(&self, devid: u16) -> Option<u64> {
        let alias = self.alias_of(devid);
        self.irq_tables
            .lock()
            .iter()
            .find(|(id, _)| *id == alias)
            .map(|(_, t)| t.block.phys)
    }

    /// Raw entry `index` of `devid`'s table (the low 32 bits only in the
    /// legacy format).
    pub fn read_irte(&self, devid: u16, index: u32) -> Option<u128> {
        let phys = self.irq_table_phys(devid)?;
        if index >= IRQ_TABLE_ENTRIES {
            return None;
        }
        let p = ptr8(phys).wrapping_add(index as usize * self.ir.entry_size());
        // SAFETY: inside the table block, which is never freed.
        Some(unsafe {
            match self.ir {
                IrMode::Ga { .. } => core::ptr::read_volatile(p as *const u128),
                _ => u128::from(core::ptr::read_volatile(p as *const u32)),
            }
        })
    }

    /// Point `devid`'s DTE at `table` (Linux `set_dte_irq_entry`): one
    /// 64-bit store of DTE[2], so the walker sees the old or the new word.
    fn hook_table(&self, devid: u16, table: u64) {
        let _g = self.dte_lock.lock();
        let p = ptr8(self.dev_table.phys).wrapping_add(devid as usize * DTE_SIZE) as *mut u64;
        // SAFETY: devid < 65536 entries of the owned device table.
        unsafe {
            let w = core::ptr::read_volatile(p.add(2));
            let w = (w & !DTE_IRQ_MASK)
                | (table & DTE_IRQ_PHYS_ADDR_MASK)
                | DTE_IRQ_REMAP_INTCTL
                | DTE_IRQ_TABLE_LEN
                | DTE_IRQ_REMAP_ENABLE;
            core::ptr::write_volatile(p.add(2), w);
        }
        fence(Ordering::SeqCst);
    }

    /// `devid` and its alias, deduplicated.
    fn irq_requesters(&self, devid: u16) -> ([u16; 2], usize) {
        let a = self.alias_of(devid);
        if a == devid {
            ([devid, devid], 1)
        } else {
            ([devid, a], 2)
        }
    }

    /// Reserve `count` (a power of two, aligned) entries of `devid`'s
    /// table, at `index` when given, allocating and hooking the table in
    /// on first use (Linux `alloc_irq_table` + `alloc_irq_index`). Returns
    /// the table's alias requester ID and the first index.
    pub fn irq_alloc(
        &self,
        devid: u16,
        count: u32,
        index: Option<u32>,
    ) -> Result<(u16, u32), IrqAllocError> {
        if self.ir == IrMode::Off {
            return Err(IrqAllocError::NoUnit);
        }
        let unit = self.unit_of(devid).ok_or(IrqAllocError::NoUnit)?;
        let alias = self.alias_of(devid);
        let mut tables = self.irq_tables.lock();
        let at = match tables.iter().position(|(id, _)| *id == alias) {
            Some(at) => at,
            None => {
                let order = if self.ir.entry_size() * IRQ_TABLE_ENTRIES as usize > 4096 {
                    1
                } else {
                    0
                };
                let block = Block::new(order).map_err(|_| IrqAllocError::Hardware)?;
                tables.push((
                    alias,
                    IrqTable {
                        block,
                        used: [0; (IRQ_TABLE_ENTRIES / 64) as usize],
                    },
                ));
                tables.len() - 1
            }
        };
        let t = &mut tables[at].1;
        // Hook the table into every requester that uses it (a no-op
        // rewrite when already there).
        let (ids, n) = self.irq_requesters(devid);
        let mut cmds = alloc::vec::Vec::with_capacity(2);
        for &id in &ids[..n] {
            let p = ptr8(self.dev_table.phys).wrapping_add(id as usize * DTE_SIZE) as *const u64;
            // SAFETY: devid < 65536 entries of the owned device table.
            let w = unsafe { core::ptr::read_volatile(p.add(2)) };
            if w & DTE_IRQ_PHYS_ADDR_MASK != t.block.phys & DTE_IRQ_PHYS_ADDR_MASK
                || w & DTE_IRQ_REMAP_INTCTL == 0
            {
                self.hook_table(id, t.block.phys);
                cmds.push(cmd_inv_dte(id));
            }
        }
        if !cmds.is_empty() {
            self.run_on(unit, &cmds)
                .map_err(|_| IrqAllocError::Hardware)?;
        }
        let free = |used: &[u64], at: u32| {
            at + count <= IRQ_TABLE_ENTRIES
                && (at..at + count).all(|i| used[(i / 64) as usize] & (1 << (i % 64)) == 0)
        };
        // Indexes below 32 are where IOAPIC pins sit (at their pin);
        // anything else sharing the table (an HPET behind the IOAPIC's
        // requester ID) starts above them. `count` (at most 32) divides
        // 32, so the rotation keeps blocks aligned.
        let at = match index {
            Some(i) => Some(i).filter(|&i| free(&t.used, i)),
            None => (0..IRQ_TABLE_ENTRIES)
                .step_by(count.max(1) as usize)
                .map(|i| (i + IOAPIC_INDEXES) % IRQ_TABLE_ENTRIES)
                .find(|&i| free(&t.used, i)),
        }
        .ok_or(IrqAllocError::NoSpace)?;
        for i in at..at + count {
            t.used[(i / 64) as usize] |= 1 << (i % 64);
        }
        Ok((alias, at))
    }

    /// Store entry `index` of `devid`'s table (`raw`: the 32-bit legacy
    /// entry in the low bits, or the whole 128-bit entry) and invalidate
    /// the cached copies (Linux `modify_irte` / `modify_irte_ga` +
    /// `iommu_flush_irt_and_complete`). A 128-bit entry is stored with one
    /// CMPXCHG16B, so the unit never reads half of it.
    pub fn irq_write(&self, devid: u16, index: u32, raw: u128) -> Result<(), IoError> {
        let unit = self.unit_of(devid).ok_or(IoError::NotMapped)?;
        let phys = self.irq_table_phys(devid).ok_or(IoError::NotMapped)?;
        if index >= IRQ_TABLE_ENTRIES {
            return Err(IoError::NotMapped);
        }
        let p = ptr8(phys).wrapping_add(index as usize * self.ir.entry_size());
        match self.ir {
            IrMode::Ga { .. } => {
                let p = p as *mut u128;
                // SAFETY: a 16-byte-aligned entry of a table never freed.
                let mut cur = unsafe { core::ptr::read_volatile(p) };
                loop {
                    // SAFETY: as above.
                    match unsafe { narf_arch::x86_64::asm::cas128(p, cur, raw) } {
                        Ok(_) => break,
                        Err(seen) => cur = seen,
                    }
                }
            }
            // SAFETY: a 4-byte entry of a table never freed.
            _ => unsafe { core::ptr::write_volatile(p as *mut u32, raw as u32) },
        }
        fence(Ordering::SeqCst);
        let (ids, n) = self.irq_requesters(devid);
        let cmds: alloc::vec::Vec<_> = ids[..n].iter().map(|&id| cmd_inv_irt(id)).collect();
        self.run_on(unit, &cmds)
    }

    /// Clear and release `count` entries from `index` of `devid`'s table
    /// (Linux `free_irte`). The table itself stays hooked in.
    pub fn irq_free(&self, devid: u16, index: u32, count: u32) {
        for i in index..(index + count).min(IRQ_TABLE_ENTRIES) {
            let _ = self.irq_write(devid, i, 0);
        }
        let alias = self.alias_of(devid);
        if let Some((_, t)) = self
            .irq_tables
            .lock()
            .iter_mut()
            .find(|(id, _)| *id == alias)
        {
            for i in index..(index + count).min(IRQ_TABLE_ENTRIES) {
                t.used[(i / 64) as usize] &= !(1 << (i % 64));
            }
        }
    }

    /// Enable every unit again over the same device table and interrupt
    /// tables, after a power transition lost the registers (Linux
    /// `amd_iommu_resume` → `reenable_iommus`).
    pub fn resume_units(&self) -> Result<(), BringUpError> {
        let mut result = Ok(());
        let cfg = *self.evt_cfg.lock();
        for u in &self.units {
            match enable_unit(u, self.dev_table.phys, self.ir) {
                // The event-log interrupt too (Linux `amd_iommu_resume` ->
                // `amd_iommu_enable_interrupts`); the unit's MSI is
                // rewritten, as the PCI core restores it for Linux.
                Ok(()) => {
                    if let Some(cfg) = cfg {
                        self.program_event_irq(u, cfg);
                    }
                }
                Err(e) => result = Err(e),
            }
        }
        result
    }

    /// Turn every unit off, translation and remapping with it (Linux
    /// `amd_iommu_suspend` → `disable_iommus`); [`Self::resume_units`]
    /// turns them back on over the same tables.
    pub fn disable_units(&self) {
        for u in &self.units {
            disable_unit(u);
        }
    }
}
