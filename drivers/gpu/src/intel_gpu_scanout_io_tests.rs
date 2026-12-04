// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

// Independent native conversations using the production PollIo adapter.
// MIT Linux b90c984d: intel_display_regs.h source offsets/bits and
// gen8_de_irq_postinstall IER latching vs IMR delivery separation.
use super::*;
use alloc::collections::BTreeMap;
use alloc::rc::Rc;
use alloc::vec::Vec;
use core::cell::RefCell;
use narf_kernel_test::{kernel_test_in, TestResult};

const FOREIGN_IIR: u32 = (1 << 0) | (1 << 6);
const LAST_PTE: u64 = GGTT_ARRAY_BASE + (GEM_SCANOUT_GTT_END / 4096 - 1) * 8;

#[derive(Default)]
struct Hardware {
    regs: BTreeMap<u64, u32>,
    writes: Vec<(u64, u32)>,
    authorized: bool,
    powered: bool,
    dropped_write: Option<u64>,
    queued_flip: bool,
    deliveries: u32,
}
#[derive(Clone)]
struct Access(Rc<RefCell<Hardware>>);
impl Access {
    fn new() -> Self {
        let mut state = Hardware {
            authorized: true,
            powered: true,
            ..Hardware::default()
        };
        state.regs.insert(Pipe::A.base() + 0x40, 100);
        state.regs.insert(0x44404, u32::MAX);
        state.regs.insert(0x44408, FOREIGN_IIR);
        state.regs.insert(0x4440c, 1); // Foreign vblank source.
        Self(Rc::new(RefCell::new(state)))
    }
    fn emit(&self, bit: u32) {
        let mut state = self.0.borrow_mut();
        let ier = state.regs[&0x4440c];
        let imr = state.regs[&0x44404];
        // IER controls latching; IMR controls delivery, independently.
        if ier & bit != 0 {
            *state.regs.entry(0x44408).or_default() |= bit;
            if imr & bit == 0 {
                state.deliveries += 1;
            }
        }
    }
}
impl MmioWindow for Access {
    fn read32(&self, offset: u64) -> u32 {
        let state = self.0.borrow();
        if !state.authorized || !state.powered {
            return u32::MAX;
        }
        *state.regs.get(&offset).unwrap_or(&0)
    }
    fn write32(&self, offset: u64, value: u32) {
        let mut state = self.0.borrow_mut();
        if !state.authorized || !state.powered {
            return;
        }
        state.writes.push((offset, value));
        if state.dropped_write == Some(offset) {
            return;
        }
        if offset == 0x44408 {
            *state.regs.entry(offset).or_default() &= !value;
            if state.queued_flip {
                *state.regs.entry(offset).or_default() |= 1 << 3;
                state.queued_flip = false;
            }
        } else {
            state.regs.insert(offset, value);
        }
    }
}
// SAFETY: native model revokes all access on either authority or power loss;
// each test owns its complete emulated register bank and has no DMA clients.
unsafe impl DisplayAccess for Access {
    fn access_ok(&self) -> bool {
        let state = self.0.borrow();
        state.authorized && state.powered
    }
}
fn adapter(access: Access, generation: Generation) -> PollIo<Access> {
    // SAFETY: isolated native bank; no GT users, UC posting semantics and no
    // other display client. The source profile's pipe A is powered/running.
    let mut io = unsafe { PollIo::new(access, generation, Pipe::A, 0x1000000) }.unwrap();
    let family = match generation {
        Generation::TigerLake => Some(crate::intel_gpu_gt::Gen12Platform::TigerLake),
        Generation::AlderLake => Some(crate::intel_gpu_gt::Gen12Platform::AlderLakeS),
        _ => None,
    };
    io.qualify_console(family, 0x84000000, 8).unwrap();
    io
}

fn smoke_scanout_io_profile_latching_and_masked_delivery() -> TestResult {
    for generation in [
        Generation::TigerLake,
        Generation::AlderLake,
        Generation::MeteorLake,
    ] {
        let access = Access::new();
        access.emit(1 << 3);
        assert_eq!(
            access.read32(0x44408),
            FOREIGN_IIR,
            "IER=0 cannot latch flipdone"
        );
        // Two preexisting flip indications require the source's two W1Cs.
        {
            let mut hw = access.0.borrow_mut();
            hw.regs.insert(0x44408, FOREIGN_IIR | (1 << 3));
            hw.queued_flip = true;
        }
        let io = adapter(access.clone(), generation);
        let expected = if generation == Generation::MeteorLake {
            (1 << 3) | (1 << 7) | (1 << 18) | (1 << 24) | (1 << 25) | (1 << 31)
        } else {
            (1 << 3) | (1 << 7) | (1 << 25) | (1 << 31)
        };
        assert_eq!(access.read32(0x4440c), 1 | expected);
        assert_eq!(access.read32(0x44404), u32::MAX);
        assert_eq!(io.read32(0x44408), FOREIGN_IIR);
        access.emit(1 << 3);
        assert_eq!(io.read32(0x44408), FOREIGN_IIR | (1 << 3));
        assert_eq!(
            access.0.borrow().deliveries,
            0,
            "poll-only status delivered IRQ"
        );
        io.write32(0x44408, 1 << 3);
        assert_eq!(io.read32(0x44408), FOREIGN_IIR);
        access.emit(1 << 7);
        assert_eq!(
            io.read32(0x44408) & (1 << 7),
            1 << 7,
            "fault source lacked IER"
        );
        // SAFETY: the native model never installed a mapping or armed a fetch.
        assert!(unsafe { io.restore_stopped() });
        assert_eq!(access.read32(0x4440c), 1);
        assert_eq!(access.read32(0x44404), u32::MAX);
        assert_eq!(access.read32(0x44408) & FOREIGN_IIR, FOREIGN_IIR);
        assert_eq!(
            io.format(),
            if generation == Generation::MeteorLake {
                PteFormat::XeLpg
            } else {
                PteFormat::Gen12
            }
        );
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/intel_gpu_scanout_io",
    smoke_scanout_io_profile_latching_and_masked_delivery
);

fn smoke_scanout_io_refuses_unsupported_conflicting_and_faulted_owners() -> TestResult {
    for case in 0..6 {
        let access = Access::new();
        let (generation, pipe, len) = match case {
            0 => (Generation::PantherLake, Pipe::A, 0x1000000),
            1 => (Generation::TigerLake, Pipe::B, 0x1000000),
            2 => (Generation::TigerLake, Pipe::A, 0x800000),
            3 => {
                let mut hw = access.0.borrow_mut();
                hw.regs.insert(0x4440c, 1 << 3);
                hw.regs.insert(0x44404, !(1 << 3));
                (Generation::TigerLake, Pipe::A, 0x1000000)
            }
            4 => {
                access.0.borrow_mut().regs.insert(0x44408, 1 << 7);
                (Generation::TigerLake, Pipe::A, 0x1000000)
            }
            _ => {
                access.0.borrow_mut().powered = false;
                (Generation::MeteorLake, Pipe::A, 0x1000000)
            }
        };
        // SAFETY: only qualification/ownership is intentionally varied; the
        // fixture owns this isolated bank and no existing DMA addresses.
        let result = unsafe { PollIo::new(access.clone(), generation, pipe, len) };
        assert!(result.is_err());
        assert!(
            access.0.borrow().writes.is_empty(),
            "refused owner changed hardware"
        );
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/intel_gpu_scanout_io",
    smoke_scanout_io_refuses_unsupported_conflicting_and_faulted_owners
);

fn smoke_scanout_io_posts_clear_and_install_without_gt_register_writes() -> TestResult {
    let access = Access::new();
    let io = adapter(access.clone(), Generation::MeteorLake);
    let before = access.0.borrow().writes.len();
    for (offset, value) in [
        (LAST_PTE, 0x12345001),
        (LAST_PTE + 4, 0x10),
        (LAST_PTE, 0),
        (LAST_PTE + 4, 0),
    ] {
        io.write32(offset, value);
        assert!(io.invalidate_ggtt());
        assert_eq!(access.read32(offset), value);
    }
    // This display-only UC mapping has no GuC/engine translation-cache user.
    // Source gen8_ggtt_invalidate skips GFX_FLSH_CNTL on these generations.
    assert!(access.0.borrow().writes[before..]
        .iter()
        .all(|(reg, _)| *reg >= 0x800000));
    access.0.borrow_mut().dropped_write = Some(LAST_PTE);
    io.write32(LAST_PTE, 0x43210001);
    assert!(
        !io.invalidate_ggtt(),
        "unposted PTE accepted as invalidated"
    );
    assert_eq!(io.read32(0x44408), u32::MAX);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/intel_gpu_scanout_io",
    smoke_scanout_io_posts_clear_and_install_without_gt_register_writes
);

fn smoke_scanout_io_revocation_power_loss_and_stolen_delivery_fail_closed() -> TestResult {
    for case in 0..7 {
        let access = Access::new();
        let io = adapter(access.clone(), Generation::TigerLake);
        let writes = access.0.borrow().writes.len();
        match case {
            0 => access.0.borrow_mut().authorized = false,
            1 => access.0.borrow_mut().powered = false,
            2 => {
                access.0.borrow_mut().regs.insert(0x44404, !(1 << 3));
            }
            3 => io.write32(0x44404, 0), // Clients cannot unmask delivery.
            4 => io.write32(0x800000, 1), // Nor touch another GGTT arena.
            5 => io.write32(0x701a4, 1), // Client viewport arms require DSB.
            _ => io.write32(0x711a4, 0), // No other pipe's origin is owned.
        }
        assert_eq!(io.read32(0x44408), u32::MAX);
        assert!(!io.invalidate_ggtt());
        io.write32(LAST_PTE, 1);
        // SAFETY: no native mapping/fetch ever existed; restoration must still
        // refuse revoked/stolen authority rather than touch a newer owner.
        assert!(!unsafe { io.restore_stopped() });
        drop(io);
        assert_eq!(access.0.borrow().writes.len(), writes);
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/intel_gpu_scanout_io",
    smoke_scanout_io_revocation_power_loss_and_stolen_delivery_fail_closed
);

fn smoke_scanout_io_restores_owned_bits_and_preserves_new_foreign_changes() -> TestResult {
    let access = Access::new();
    // Source initially disabled, delivery unmasked: construction masks before
    // enabling IER, restoration must disable IER before unmasking delivery.
    access.0.borrow_mut().regs.insert(0x44404, !(1 << 3));
    let io = adapter(access.clone(), Generation::TigerLake);
    // The full production KMS fixtures restore a panned primary through this
    // adapter and Presenter latch. Pin its narrow CPU write permission here
    // on both arches too: a zero origin, still under current status ownership.
    access.0.borrow_mut().regs.insert(0x701a4, 0x10003);
    io.write32(0x701a4, 0);
    assert_eq!(io.read32(0x701a4), 0);
    {
        let mtl = Access::new();
        let layout = adapter(mtl.clone(), Generation::MeteorLake);
        mtl.0.borrow_mut().regs.insert(0x70180, 0x84000400);
        mtl.0.borrow_mut().regs.insert(0x70188, 1);
        layout.write32(0x70188, 8);
        layout.write32(0x70180, 0x84000000);
        assert_eq!(layout.read32(0x70180), 0x84000000);
        assert_eq!(layout.read32(0x70188), 8);
        // SAFETY: this isolated adapter mapped no pages and has no fetcher.
        assert!(unsafe { layout.restore_stopped() });
    }
    {
        let mut hw = access.0.borrow_mut();
        *hw.regs.get_mut(&0x4440c).unwrap() |= 1 << 10;
        *hw.regs.get_mut(&0x44404).unwrap() &= !(1 << 5);
    }
    let before = access.0.borrow().writes.len();
    // SAFETY: no owned mapping or fetch was created in this native model.
    assert!(unsafe { io.restore_stopped() });
    assert_eq!(access.read32(0x4440c), 1 | (1 << 10));
    assert_eq!(access.read32(0x44404), !(1 << 3) & !(1 << 5));
    assert_eq!(access.read32(0x44408), FOREIGN_IIR);
    assert_eq!(
        access.0.borrow().writes[before..],
        [
            (0x4440c, 1 | (1 << 10)),
            (0x44408, 1 << 3),
            (0x44408, 1 << 3),
            (0x44404, !(1 << 3) & !(1 << 5)),
        ]
    );
    // A restored adapter cannot be reused to create a new mapping or flip.
    let writes = access.0.borrow().writes.len();
    io.write32(LAST_PTE, 1);
    assert_eq!(access.0.borrow().writes.len(), writes);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/intel_gpu_scanout_io",
    smoke_scanout_io_restores_owned_bits_and_preserves_new_foreign_changes
);

fn smoke_scanout_io_reset_replacement_preserves_original_status_and_poison() -> TestResult {
    let access = Access::new();
    access.0.borrow_mut().regs.insert(IMR, !(1 << 3));
    let old = adapter(access.clone(), Generation::MeteorLake);
    let saved = old.saved_status();
    old.poison();
    // SAFETY: this fixture owns current power/authority and the entire status
    // bank. No GEM mapping was created. Reset invalidated only the old view.
    let replacement = unsafe {
        PollIo::after_reset(
            access.clone(),
            Generation::MeteorLake,
            Pipe::A,
            0x1000000,
            saved,
        )
    }
    .unwrap();
    assert_eq!(old.read32(FRAME_COUNT + Pipe::A.base()), u32::MAX);
    // SAFETY: the fixture has no display or GT fetcher and no mappings.
    assert!(unsafe { replacement.restore_stopped() });
    assert_eq!(access.read32(IER), 1);
    assert_eq!(access.read32(IMR), !(1 << 3));
    let before = access.0.borrow().writes.len();
    old.write32(LAST_PTE, 1);
    assert_eq!(old.read32(IER), u32::MAX);
    assert_eq!(access.0.borrow().writes.len(), before);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/intel_gpu_scanout_io",
    smoke_scanout_io_reset_replacement_preserves_original_status_and_poison
);

fn smoke_scanout_io_gen12_console_layout_exact_family_and_fresh_reset_binding() -> TestResult {
    use crate::intel_gpu_gt::Gen12Platform;
    for (family, expected) in [
        (Gen12Platform::TigerLake, 0x84000000),
        (Gen12Platform::AlderLakeS, 0x84000000),
        (Gen12Platform::AlderLakeP, 0x94000000),
        (Gen12Platform::AlderLakeN, 0x94000000),
    ] {
        let generation = if family == Gen12Platform::TigerLake {
            Generation::TigerLake
        } else {
            Generation::AlderLake
        };
        let access = Access::new();
        let mut io =
            // SAFETY: this fixture exclusively owns the simulated pipe/status access.
            unsafe { PollIo::new(access.clone(), generation, Pipe::A, 0x1000000) }.unwrap();
        assert_eq!(
            io.qualify_console(Some(family), expected ^ 0x10000000, 8),
            Err(IoError::Unsupported)
        );
        assert_eq!(
            io.qualify_console(None, expected, 8),
            Err(IoError::Unsupported)
        );
        let other_family = if family == Gen12Platform::TigerLake {
            Gen12Platform::AlderLakeP
        } else {
            Gen12Platform::TigerLake
        };
        assert_eq!(
            io.qualify_console(Some(other_family), expected, 8),
            Err(IoError::Unsupported)
        );
        io.qualify_console(Some(family), expected, 8).unwrap();
        // Source X stride is512-byte tile units, not the original64-byte
        // linear units. These are the production adapter's actual writes.
        access.0.borrow_mut().regs.insert(0x70180, expected | 0x400);
        access.0.borrow_mut().regs.insert(0x70188, 1);
        io.write32(0x70188, 8);
        io.write32(0x70180, expected);
        assert_eq!((io.read32(0x70180), io.read32(0x70188)), (expected, 8));
        let saved = io.saved_status();
        io.poison();
        // Reset starts a new status observation but must retain the original
        // console layout instead of sampling interrupted X shadow values.
        access.0.borrow_mut().regs.insert(0x70180, expected | 0x400);
        access.0.borrow_mut().regs.insert(0x70188, 1);
        let mut fresh =
            // SAFETY: this fixture exclusively owns the simulated pipe/status access.
            unsafe { PollIo::after_reset(access.clone(), generation, Pipe::A, 0x1000000, saved) }
                .unwrap();
        fresh.qualify_console(Some(family), expected, 8).unwrap();
        fresh.write32(0x70188, 8);
        fresh.write32(0x70180, expected);
        assert_eq!(
            (fresh.read32(0x70180), fresh.read32(0x70188)),
            (expected, 8)
        );
        assert_eq!(
            fresh.qualify_console(Some(family), expected, 16),
            Err(IoError::Conflict)
        );
        for bad in [
            expected ^ 0x10000000,
            expected | 0x20000000,
            expected | 0x40000000,
        ] {
            let access = Access::new();
            let mut refused =
                // SAFETY: this fixture exclusively owns the simulated pipe/status access.
                unsafe { PollIo::new(access.clone(), generation, Pipe::A, 0x1000000) }.unwrap();
            refused.qualify_console(Some(family), expected, 8).unwrap();
            access.0.borrow_mut().regs.insert(0x70180, bad | 0x400);
            access.0.borrow_mut().regs.insert(0x70188, 1);
            let writes = access.0.borrow().writes.len();
            refused.write32(0x70188, 8);
            assert_eq!(access.0.borrow().writes.len(), writes);
            assert_eq!(refused.read32(0x70180), u32::MAX);
        }
    }
    let mtl = Access::new();
    let mut io =
        // SAFETY: this fixture exclusively owns the simulated pipe/status access.
        unsafe { PollIo::new(mtl.clone(), Generation::MeteorLake, Pipe::A, 0x1000000) }.unwrap();
    assert_eq!(
        io.qualify_console(None, 0x94000000, 8),
        Err(IoError::Unsupported)
    );
    assert_eq!(
        io.qualify_console(Some(Gen12Platform::AlderLakeP), 0x94000000, 8),
        Err(IoError::Unsupported)
    );
    io.qualify_console(None, 0x84000000, 8).unwrap();
    mtl.0.borrow_mut().regs.insert(0x70180, 0x84000400);
    mtl.0.borrow_mut().regs.insert(0x70188, 1);
    let writes = mtl.0.borrow().writes.len();
    io.write32(0x70188, 16);
    assert_eq!(
        mtl.0.borrow().writes.len(),
        writes,
        "only retained original pitch is authorized"
    );
    let mtl = Access::new();
    let mut io =
        // SAFETY: this fixture exclusively owns the simulated pipe/status access.
        unsafe { PollIo::new(mtl.clone(), Generation::MeteorLake, Pipe::A, 0x1000000) }.unwrap();
    io.qualify_console(None, 0x84002000, 8).unwrap();
    mtl.0.borrow_mut().regs.insert(0x70180, 0x84002400);
    mtl.0.borrow_mut().regs.insert(0x70188, 1);
    io.write32(0x70188, 8);
    io.write32(0x70180, 0x84002000);
    assert_eq!((io.read32(0x70180), io.read32(0x70188)), (0x84002000, 8));
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/intel_gpu_scanout_io",
    smoke_scanout_io_gen12_console_layout_exact_family_and_fresh_reset_binding
);
