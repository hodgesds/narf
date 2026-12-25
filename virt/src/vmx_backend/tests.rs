// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors

//! Fixture tests for the VMX `KVM_RUN` backend: the run
//! loop over a software VMCS with scripted exits, and the
//! VMX chardev bridge over fixture pages and fake VMXON.

use super::*;
use alloc::boxed::Box;
use alloc::vec;
use core::sync::atomic::{AtomicU8, Ordering};

use narf_arch::x86_64::slat::{ENTRIES_PER_TABLE, EPT_CACHE_WB};
use narf_arch::x86_64::vmx_guest::{cr0, cr4, efer, SoftVmcs, AR_UNUSABLE};

use crate::memslot::{Memslot, RangePinValidator};
use crate::vmx_cpu::VmxonPage;

// ── Host and guest fixtures ─────────────────────────────────

const FIXED: CrFixedBits = CrFixedBits {
    cr0_fixed0: cr0::PE | cr0::NE | cr0::PG,
    cr0_fixed1: 0xFFFF_FFFF,
    cr4_fixed0: cr4::VMXE,
    cr4_fixed1: 0x0077_7FFF,
};

/// Capability MSRs where every control may be 1 and none
/// must be, EPT with WB/4-level/INVEPT single-context.
fn msrs(secondary_may: u32) -> VmxCapabilityMsrs {
    let all = u64::from(u32::MAX) << 32;
    VmxCapabilityMsrs::from_raw(
        0x13 | (4096u64 << 32) | (6u64 << 50) | (1u64 << 55),
        all,
        all,
        u64::from(secondary_may) << 32,
        all,
        all,
        (1 << 6) | (1 << 14) | (1 << 20) | (1 << 25) | (1 << 32) | (1 << 41),
    )
}

fn host_caps() -> VmxHostCaps {
    VmxHostCaps {
        msrs: msrs(u32::MAX),
        fixed: FIXED,
        features: HostFeatures { rdtscp: true },
    }
}

fn vmx_caps() -> VmxCaps {
    VmxCaps {
        supported: true,
        feature_locked: true,
        vmxon_outside_smx: true,
        ept_supported: true,
        vpid_supported: true,
        unrestricted_guest: true,
        ..VmxCaps::default()
    }
}

/// Flat 32-bit protected mode, paging off, IF clear.
fn flat32() -> GuestState {
    let mut s = GuestState {
        rip: 0x1000,
        rsp: 0x8000,
        rflags: 2,
        cr0: cr0::PE | cr0::ET | cr0::NE,
        cr4: 0,
        pat: PAT_RESET,
        ..GuestState::default()
    };
    let code = SegmentAttrs {
        type_: 0xB,
        s: true,
        present: true,
        db: true,
        g: true,
        ..SegmentAttrs::default()
    };
    let data = SegmentAttrs { type_: 3, ..code };
    for reg in [SegReg::Es, SegReg::Ss, SegReg::Ds, SegReg::Fs, SegReg::Gs] {
        *s.seg_mut(reg) = Segment {
            selector: 0x10,
            base: 0,
            limit: 0xFFFF_FFFF,
            access_rights: data.to_access_rights(),
        };
    }
    *s.seg_mut(SegReg::Cs) = Segment {
        selector: 0x8,
        base: 0,
        limit: 0xFFFF_FFFF,
        access_rights: code.to_access_rights(),
    };
    s.seg_mut(SegReg::Ldtr).access_rights = AR_UNUSABLE;
    *s.seg_mut(SegReg::Tr) = Segment {
        selector: 0x18,
        base: 0,
        limit: 0x67,
        access_rights: SegmentAttrs {
            type_: 0xB,
            present: true,
            ..SegmentAttrs::default()
        }
        .to_access_rights(),
    };
    s.gdtr_limit = 0x1f;
    s.idtr_limit = 0x3ff;
    s
}

/// Guest RAM: one slot at GPA 0 (64 KiB), host-virtual
/// 0x1000_0000, pinned to HPA 0x80_0000 + offset.
const RAM_SIZE: u64 = 0x1_0000;
const HPA_BASE: u64 = 0x80_0000;
const MMIO_GPA: u64 = 0x10_0000;

struct FixturePool {
    tables: Vec<[u64; ENTRIES_PER_TABLE]>,
    used: usize,
}

impl core::fmt::Debug for FixturePool {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("FixturePool")
            .field("used", &self.used)
            .finish()
    }
}

impl FixturePool {
    fn new() -> Self {
        Self {
            tables: vec![[0; ENTRIES_PER_TABLE]; 16],
            used: 0,
        }
    }
}

const POOL_BASE: u64 = 0x40_0000;

impl PagePool for FixturePool {
    fn alloc(&mut self) -> Option<usize> {
        if self.used >= self.tables.len() {
            return None;
        }
        let idx = self.used;
        self.used += 1;
        self.tables[idx].fill(0);
        Some(idx)
    }
    fn phys(&self, idx: usize) -> u64 {
        POOL_BASE + idx as u64 * 4096
    }
    fn resolve(&self, phys: u64) -> Option<usize> {
        if phys < POOL_BASE || phys & 0xfff != 0 {
            return None;
        }
        let idx = ((phys - POOL_BASE) / 4096) as usize;
        (idx < self.used).then_some(idx)
    }
    fn table(&self, idx: usize) -> &[u64; ENTRIES_PER_TABLE] {
        &self.tables[idx]
    }
    fn table_mut(&mut self, idx: usize) -> &mut [u64; ENTRIES_PER_TABLE] {
        &mut self.tables[idx]
    }
}

/// Host-physical memory backing the RAM slot. Atomic
/// bytes so PV production writes through `&self`.
#[derive(Debug)]
struct FixturePhys {
    mem: Vec<AtomicU8>,
}

impl FixturePhys {
    fn new(mem: Vec<u8>) -> Self {
        Self {
            mem: mem.into_iter().map(AtomicU8::new).collect(),
        }
    }
    fn byte(&self, off: usize) -> u8 {
        self.mem[off].load(Ordering::Relaxed)
    }
}

impl HostPhysAccess for FixturePhys {
    fn read_phys(&self, pa: u64, buf: &mut [u8]) -> bool {
        let Some(off) = pa.checked_sub(HPA_BASE) else {
            return false;
        };
        let off = off as usize;
        if off + buf.len() > self.mem.len() {
            return false;
        }
        for (i, b) in buf.iter_mut().enumerate() {
            *b = self.byte(off + i);
        }
        true
    }
    fn write_phys(&self, pa: u64, buf: &[u8]) -> bool {
        let Some(off) = pa.checked_sub(HPA_BASE) else {
            return false;
        };
        let off = off as usize;
        if off + buf.len() > self.mem.len() {
            return false;
        }
        for (i, b) in buf.iter().enumerate() {
            self.mem[off + i].store(*b, Ordering::Relaxed);
        }
        true
    }
}

/// Guest RAM with `code` placed at GPA 0x1000.
fn phys_with_code(code: &[u8]) -> &'static FixturePhys {
    let mut mem = vec![0u8; RAM_SIZE as usize];
    mem[0x1000..0x1000 + code.len()].copy_from_slice(code);
    Box::leak(Box::new(FixturePhys::new(mem)))
}

fn registry() -> MemslotRegistry {
    let validator = RangePinValidator {
        allowed: vec![(0x1000_0000, 0x2000_0000)],
        forbidden: vec![],
    };
    let mut reg = MemslotRegistry::new();
    reg.set(
        Memslot {
            slot: 0,
            flags: 0,
            guest_phys_addr: 0,
            memory_size: RAM_SIZE,
            userspace_addr: 0x1000_0000,
        },
        &validator,
    )
    .unwrap();
    reg
}

type FixtureBackend = VmxRunBackend<FixturePool>;

fn backend(phys: &'static (dyn HostPhysAccess + Sync)) -> FixtureBackend {
    let slat = VmxSlat::new(FixturePool::new(), EPT_CACHE_WB, vec![]).unwrap();
    let page = Box::leak(Box::new([0u64; 512])).as_mut_ptr().cast::<u8>();
    // SAFETY: fixture — the VMCS page is a leaked buffer,
    // and `run_fixture` never executes a VMX instruction.
    unsafe {
        VmxRunBackend::new(
            &vmx_caps(),
            host_caps(),
            slat,
            page,
            0x30_0000,
            1,
            None,
            // Written only by a hardware entry.
            PinnedPage {
                virt: core::ptr::null_mut(),
                phys: 0x31_0000,
            },
            phys,
        )
    }
    .unwrap()
}

/// A `kvm` vCPU whose regs/sregs hold `s` (built through
/// the backend's own sync-out, so the image is what
/// `KVM_GET_SREGS` would report).
fn vcpu_with(s: &GuestState) -> Vcpu {
    let guest = GuestVcpu::new(
        0x1000,
        compute_guest_controls(&msrs(u32::MAX)).unwrap(),
        msrs(u32::MAX).primary_proc_based,
        FIXED,
        HostFeatures::default(),
        1,
        None,
        None,
    )
    .unwrap();
    let mut vmcs = SoftVmcs::new();
    write_guest_state(&mut vmcs, s, FIXED, [0; 4]);
    let mut vcpu = Vcpu::new(0);
    sync_out(&guest, &vmcs, &mut vcpu);
    vcpu
}

/// Scripted exit: what the CPU would leave in the VMCS.
#[derive(Copy, Clone, Debug)]
struct ScriptedExit {
    reason: u32,
    qual: u64,
    len: u32,
    gpa: u64,
}

fn exit_of(reason: u32, qual: u64, len: u32) -> ScriptedExit {
    ScriptedExit {
        reason,
        qual,
        len,
        gpa: 0,
    }
}

const HLT: u32 = 12;
const IO: u32 = 30;
const VMCALL: u32 = 18;
const EPT_VIOLATION: u32 = 48;
const INTERRUPT_WINDOW: u32 = 7;
const NMI_WINDOW: u32 = 8;

/// Run once with `script` as the exits the CPU takes,
/// in order. Entries past the script fail the test.
fn run(
    b: &mut FixtureBackend,
    vmcs: &mut SoftVmcs,
    vcpu: &mut Vcpu,
    reg: &MemslotRegistry,
    script: &[ScriptedExit],
) -> KvmResult<Exit> {
    let mut next = 0usize;
    let result = b.run_fixture(vmcs, vcpu, reg, &mut |_, vmcs| {
        let e = script
            .get(next)
            .copied()
            .expect("entry past the scripted exits");
        next += 1;
        vmcs.write(field::VM_EXIT_REASON, u64::from(e.reason));
        vmcs.write(field::EXIT_QUALIFICATION, e.qual);
        vmcs.write(field::VM_EXIT_INSTRUCTION_LENGTH, u64::from(e.len));
        vmcs.write(field::VM_EXIT_INTERRUPTION_INFORMATION, 0);
        vmcs.write(field::IDT_VECTORING_INFORMATION, 0);
        vmcs.write(field::GUEST_PHYSICAL_ADDRESS, e.gpa);
        Ok(())
    });
    assert_eq!(next, script.len(), "every scripted exit taken");
    result
}

fn rip(vcpu: &Vcpu) -> u64 {
    vcpu.regs.words[16]
}

// ── Run loop ────────────────────────────────────────────────

#[test]
fn out_then_hlt_completes_and_advances() {
    let reg = registry();
    let mut b = backend(&NO_PHYS_ACCESS);
    let mut vmcs = SoftVmcs::new();
    let mut vcpu = vcpu_with(&flat32());
    vcpu.regs.words[R_RAX] = 0x41;

    // out dx, al (1 byte, port 0x3f8).
    let out = exit_of(IO, 0x3f8 << 16, 1);
    let exit = run(&mut b, &mut vmcs, &mut vcpu, &reg, &[out]).unwrap();
    assert_eq!(
        exit,
        Exit::Io {
            direction_in: false,
            size: 1,
            port: 0x3f8,
            count: 1,
            data: vec![0x41],
        }
    );
    // Memslot synced into EPT, pinned at the fixture HPA.
    assert_eq!(
        b.slat().lookup(0x1000).map(|(hpa, _)| hpa),
        Some(HPA_BASE + 0x1000)
    );

    let exit = run(&mut b, &mut vmcs, &mut vcpu, &reg, &[exit_of(HLT, 0, 1)]).unwrap();
    assert_eq!(exit, Exit::Hlt);
    // OUT skipped on completion, HLT skipped by dispatch.
    assert_eq!(rip(&vcpu), 0x1002);
    assert_eq!(b.state(), VcpuState::Halted);
}

/// Guest payload fixture, VMX half: a fresh vCPU enters
/// at the architectural reset image (RIP 0xfff0 under CS
/// F000/FFFF0000, real-mode CR0) with no VMM setup, and a
/// scripted HLT there completes and advances past it.
/// Fixture only — scripted exit, no VMLAUNCH, no hardware
/// claim.
#[test]
fn fresh_vcpu_enters_at_reset_image() {
    let reg = registry();
    let mut b = backend(&NO_PHYS_ACCESS);
    let mut vmcs = SoftVmcs::new();
    let mut vcpu = Vcpu::new(0);
    let exit = run(&mut b, &mut vmcs, &mut vcpu, &reg, &[exit_of(HLT, 0, 1)]).unwrap();
    assert_eq!(exit, Exit::Hlt);
    assert_eq!(vmcs.read(field::GUEST_CS_SELECTOR), 0xf000);
    assert_eq!(vmcs.read(field::GUEST_CS_BASE), 0xffff_0000);
    // Guest-visible CR0 is the reset value (read shadow);
    // hardware CR0 additionally carries the fixed bits.
    assert_eq!(vmcs.read(field::CR0_READ_SHADOW), 0x6000_0010);
    // HLT at the reset vector, skipped by dispatch.
    assert_eq!(rip(&vcpu), 0xfff1);
    assert_eq!(vcpu.regs.rflags(), 0x2);
}

#[test]
fn in_completion_lands_in_ax() {
    let reg = registry();
    let mut b = backend(&NO_PHYS_ACCESS);
    let mut vmcs = SoftVmcs::new();
    let mut vcpu = vcpu_with(&flat32());
    vcpu.regs.words[R_RAX] = 0xffff_0000;

    // in ax, dx (size 2, direction in).
    let exit = run(
        &mut b,
        &mut vmcs,
        &mut vcpu,
        &reg,
        &[exit_of(IO, (0x60 << 16) | (1 << 3) | 1, 1)],
    )
    .unwrap();
    assert!(
        matches!(
            exit,
            Exit::Io {
                direction_in: true,
                size: 2,
                port: 0x60,
                ..
            }
        ),
        "{exit:?}"
    );
    vcpu.run_area[PIO_DATA_OFFSET..PIO_DATA_OFFSET + 2].copy_from_slice(&[0x34, 0x12]);
    run(&mut b, &mut vmcs, &mut vcpu, &reg, &[exit_of(HLT, 0, 1)]).unwrap();
    assert_eq!(vcpu.regs.words[R_RAX], 0xffff_1234);
    assert_eq!(rip(&vcpu), 0x1002);
}

#[test]
fn string_io_is_an_emulation_error_and_faults() {
    let reg = registry();
    let mut b = backend(&NO_PHYS_ACCESS);
    let mut vmcs = SoftVmcs::new();
    let mut vcpu = vcpu_with(&flat32());
    // rep outsb.
    let exit = run(
        &mut b,
        &mut vmcs,
        &mut vcpu,
        &reg,
        &[exit_of(IO, (0x3f8 << 16) | (1 << 4) | (1 << 5), 2)],
    )
    .unwrap();
    assert!(matches!(exit, Exit::InternalError { suberror: 1, .. }));
    assert_eq!(b.state(), VcpuState::Faulted);
    // Terminal until reset.
    let again = run(&mut b, &mut vmcs, &mut vcpu, &reg, &[]).unwrap();
    assert_eq!(
        again,
        Exit::FailEntry {
            hardware_entry_failure_reason: u64::MAX,
            cpu: 0
        }
    );
    b.reset();
    assert_eq!(b.state(), VcpuState::Ready);
}

#[test]
fn mmio_write_decoded_from_guest_memory() {
    let reg = registry();
    // mov [eax], ecx
    let mut b = backend(phys_with_code(&[0x89, 0x08]));
    let mut vmcs = SoftVmcs::new();
    let mut vcpu = vcpu_with(&flat32());
    vcpu.regs.words[R_RAX] = MMIO_GPA;
    vcpu.regs.words[R_RCX] = 0xdead_beef;

    let ept = ScriptedExit {
        gpa: MMIO_GPA,
        ..exit_of(EPT_VIOLATION, 0b010, 0)
    };
    let exit = run(&mut b, &mut vmcs, &mut vcpu, &reg, &[ept]).unwrap();
    assert_eq!(
        exit,
        Exit::Mmio {
            phys_addr: MMIO_GPA,
            data: [0xef, 0xbe, 0xad, 0xde, 0, 0, 0, 0],
            len: 4,
            is_write: true,
        }
    );
    run(&mut b, &mut vmcs, &mut vcpu, &reg, &[exit_of(HLT, 0, 1)]).unwrap();
    // Two-byte MOV skipped on completion, then HLT.
    assert_eq!(rip(&vcpu), 0x1003);
}

#[test]
fn mmio_read_writes_back_the_destination() {
    let reg = registry();
    // mov ecx, [eax]
    let mut b = backend(phys_with_code(&[0x8b, 0x08]));
    let mut vmcs = SoftVmcs::new();
    let mut vcpu = vcpu_with(&flat32());
    vcpu.regs.words[R_RAX] = MMIO_GPA + 4;
    vcpu.regs.words[R_RCX] = u64::MAX;

    let ept = ScriptedExit {
        gpa: MMIO_GPA + 4,
        ..exit_of(EPT_VIOLATION, 0b001, 0)
    };
    let exit = run(&mut b, &mut vmcs, &mut vcpu, &reg, &[ept]).unwrap();
    assert!(matches!(
        exit,
        Exit::Mmio {
            phys_addr,
            len: 4,
            is_write: false,
            ..
        } if phys_addr == MMIO_GPA + 4
    ));
    // kvm_run.mmio.data
    vcpu.run_area[40..48].copy_from_slice(&0x1122_3344u64.to_le_bytes());
    run(&mut b, &mut vmcs, &mut vcpu, &reg, &[exit_of(HLT, 0, 1)]).unwrap();
    // 32-bit destination zero-extends.
    assert_eq!(vcpu.regs.words[R_RCX], 0x1122_3344);
    assert_eq!(rip(&vcpu), 0x1003);
}

#[test]
fn mmio_without_a_memory_reader_is_an_emulation_error() {
    let reg = registry();
    let mut b = backend(&NO_PHYS_ACCESS);
    let mut vmcs = SoftVmcs::new();
    let mut vcpu = vcpu_with(&flat32());
    let ept = ScriptedExit {
        gpa: MMIO_GPA,
        ..exit_of(EPT_VIOLATION, 0b010, 0)
    };
    let exit = run(&mut b, &mut vmcs, &mut vcpu, &reg, &[ept]).unwrap();
    assert!(matches!(exit, Exit::InternalError { suberror: 1, .. }));
    assert_eq!(b.state(), VcpuState::Faulted);
}

#[test]
fn hypercall_returns_through_rax() {
    let reg = registry();
    let mut b = backend(&NO_PHYS_ACCESS);
    let mut vmcs = SoftVmcs::new();
    let mut vcpu = vcpu_with(&flat32());
    vcpu.regs.words[R_RAX] = 9;
    vcpu.regs.words[R_RBX] = 1;
    vcpu.regs.words[R_RCX] = 2;
    vcpu.regs.words[R_RDX] = 3;
    vcpu.regs.words[R_RSI] = 4;

    let exit = run(&mut b, &mut vmcs, &mut vcpu, &reg, &[exit_of(VMCALL, 0, 3)]).unwrap();
    assert_eq!(
        exit,
        Exit::Hypercall {
            nr: 9,
            args: [1, 2, 3, 4, 0, 0],
            longmode: false,
        }
    );
    // kvm_run.hypercall.ret
    vcpu.run_area[32 + 56..32 + 64].copy_from_slice(&0x55u64.to_le_bytes());
    run(&mut b, &mut vmcs, &mut vcpu, &reg, &[exit_of(HLT, 0, 1)]).unwrap();
    assert_eq!(vcpu.regs.words[R_RAX], 0x55);
    assert_eq!(rip(&vcpu), 0x1004);
}

#[test]
fn entry_failure_reports_the_full_exit_reason() {
    let reg = registry();
    let mut b = backend(&NO_PHYS_ACCESS);
    let mut vmcs = SoftVmcs::new();
    let mut vcpu = vcpu_with(&flat32());
    // Basic 33 (invalid guest state) with bit 31 set.
    let exit = run(
        &mut b,
        &mut vmcs,
        &mut vcpu,
        &reg,
        &[exit_of(33 | (1 << 31), 0, 0)],
    )
    .unwrap();
    assert_eq!(
        exit,
        Exit::FailEntry {
            hardware_entry_failure_reason: 33 | (1 << 31),
            cpu: 0
        }
    );
}

#[test]
fn vmlaunch_failure_reports_the_instruction_error() {
    let reg = registry();
    let mut b = backend(&NO_PHYS_ACCESS);
    let mut vmcs = SoftVmcs::new();
    let mut vcpu = vcpu_with(&flat32());
    let exit = b
        .run_fixture(&mut vmcs, &mut vcpu, &reg, &mut |_, _| {
            Err(VmxError::EntryFailed {
                instruction_error: 7,
            })
        })
        .unwrap();
    assert_eq!(
        exit,
        Exit::FailEntry {
            hardware_entry_failure_reason: 7,
            cpu: 0
        }
    );
    assert_eq!(b.state(), VcpuState::Faulted);
}

#[test]
fn interrupt_injected_when_the_window_opens() {
    let reg = registry();
    let mut b = backend(&NO_PHYS_ACCESS);
    let mut vmcs = SoftVmcs::new();
    let mut vcpu = vcpu_with(&flat32());
    // IF clear: the vector cannot go in at entry.
    vcpu.pending.push(PendingIrq::Vector(0x30));
    let mut entries = 0;
    let exit = b
        .run_fixture(&mut vmcs, &mut vcpu, &reg, &mut |guest, vmcs| {
            entries += 1;
            match entries {
                1 => {
                    assert!(guest.interrupt_window_armed());
                    assert!(guest.pending_event().is_none());
                    // The guest executes STI; the window opens.
                    vmcs.write(field::GUEST_RFLAGS, 0x202);
                    vmcs.write(field::VM_EXIT_REASON, u64::from(INTERRUPT_WINDOW));
                }
                _ => {
                    assert!(guest.pending_event().is_some());
                    vmcs.write(field::VM_EXIT_REASON, u64::from(HLT));
                    vmcs.write(field::VM_EXIT_INSTRUCTION_LENGTH, 1);
                }
            }
            Ok(())
        })
        .unwrap();
    assert_eq!(entries, 2);
    assert_eq!(exit, Exit::Hlt);
    assert!(vcpu.pending.is_empty());
}

/// The host asks for the CPU right before the entry: the guest is
/// not entered, the run ends as after a host interrupt, and what
/// was queued for the guest goes in at the next one.
#[test]
fn no_entry_while_the_host_wants_the_cpu() {
    let reg = registry();
    let mut b = backend(&NO_PHYS_ACCESS);
    let mut vmcs = SoftVmcs::new();
    let mut vcpu = vcpu_with(&flat32());
    vcpu.regs.words[17] = 0x202;
    vcpu.pending.push(PendingIrq::Vector(0x30));
    let mut entries = 0;
    for (wanted, exit) in [(true, Exit::Intr), (true, Exit::Intr), (false, Exit::Hlt)] {
        vcpu.host_wants_cpu = if wanted { || true } else { || false };
        let ended = b
            .run_fixture(&mut vmcs, &mut vcpu, &reg, &mut |guest, vmcs| {
                entries += 1;
                assert_eq!(guest.pending_event().map(|e| e.vector()), Some(0x30));
                vmcs.write(field::VM_EXIT_REASON, u64::from(HLT));
                vmcs.write(field::VM_EXIT_INSTRUCTION_LENGTH, 1);
                Ok(())
            })
            .unwrap();
        assert_eq!(ended, exit);
        assert_eq!(entries, usize::from(!wanted));
    }
}

/// The vector of `KVM_INTERRUPT` goes in before an NMI, and any
/// other after it.
#[test]
fn an_nmi_goes_in_between_the_vectors() {
    let reg = registry();
    let mut b = backend(&NO_PHYS_ACCESS);
    let mut vmcs = SoftVmcs::new();
    let mut vcpu = vcpu_with(&flat32());
    vcpu.regs.words[17] = 0x202;
    for irq in [
        PendingIrq::Vector(0x41),
        PendingIrq::Nmi,
        PendingIrq::External(0x30),
    ] {
        vcpu.pending.push(irq);
    }
    let mut delivered = Vec::new();
    let exit = b
        .run_fixture(&mut vmcs, &mut vcpu, &reg, &mut |guest, vmcs| {
            delivered.push(guest.pending_event().map(|e| e.vector()));
            // The entry delivers the event.
            guest.reset();
            let reason = [NMI_WINDOW, INTERRUPT_WINDOW, HLT][delivered.len() - 1];
            vmcs.write(field::VM_EXIT_REASON, u64::from(reason));
            vmcs.write(field::VM_EXIT_INSTRUCTION_LENGTH, 1);
            Ok(())
        })
        .unwrap();
    assert_eq!(delivered, [Some(0x30), Some(2), Some(0x41)]);
    assert_eq!(exit, Exit::Hlt);
    assert!(vcpu.pending.is_empty());
}

/// An alignment check that interrupts the delivery of an
/// interrupt goes to the guest first, and the interrupt after it.
#[test]
fn interrupted_interrupt_follows_the_exception() {
    let reg = registry();
    let mut b = backend(&NO_PHYS_ACCESS);
    let mut vmcs = SoftVmcs::new();
    let mut vcpu = vcpu_with(&flat32());
    vcpu.regs.words[17] = 0x202;
    vcpu.pending.push(PendingIrq::Vector(0x30));
    let mut entries = 0;
    let exit = b
        .run_fixture(&mut vmcs, &mut vcpu, &reg, &mut |guest, vmcs| {
            entries += 1;
            let event = guest.pending_event().map(|e| e.vector());
            match entries {
                1 => {
                    assert_eq!(event, Some(0x30));
                    vmcs.write(field::VM_EXIT_REASON, 0);
                    vmcs.write(
                        field::VM_EXIT_INTERRUPTION_INFORMATION,
                        (1 << 31) | (1 << 11) | (3 << 8) | 17,
                    );
                    vmcs.write(field::IDT_VECTORING_INFORMATION, (1 << 31) | 0x30);
                }
                2 => {
                    assert_eq!(event, Some(17));
                    assert!(guest.interrupt_window_armed());
                    // The entry delivers the event.
                    guest.reset();
                    vmcs.write(field::VM_EXIT_REASON, u64::from(INTERRUPT_WINDOW));
                    vmcs.write(field::IDT_VECTORING_INFORMATION, 0);
                }
                _ => {
                    assert_eq!(event, Some(0x30));
                    vmcs.write(field::VM_EXIT_REASON, u64::from(HLT));
                    vmcs.write(field::VM_EXIT_INSTRUCTION_LENGTH, 1);
                }
            }
            Ok(())
        })
        .unwrap();
    assert_eq!((entries, exit), (3, Exit::Hlt));
    assert!(vcpu.pending.is_empty());
}

/// With `immediate_exit` the port read that waits for the VMM's
/// data is finished and the guest is not entered.
#[test]
fn immediate_exit_completes_an_owed_in() {
    let reg = registry();
    let mut b = backend(&NO_PHYS_ACCESS);
    let mut vmcs = SoftVmcs::new();
    let mut vcpu = vcpu_with(&flat32());
    // in al, dx.
    let input = exit_of(IO, (0x60 << 16) | (1 << 3), 1);
    run(&mut b, &mut vmcs, &mut vcpu, &reg, &[input]).unwrap();
    assert!(b.owes_completion());
    let before = rip(&vcpu);
    vcpu.run_area[PIO_DATA_OFFSET] = 0x5a;
    vcpu.run_area[1] = 1; // immediate_exit
    assert_eq!(run(&mut b, &mut vmcs, &mut vcpu, &reg, &[]), Ok(Exit::Intr));
    assert!(!b.owes_completion());
    assert_eq!(rip(&vcpu), before + 1);
    assert_eq!(vcpu.regs.words[R_RAX] & 0xff, 0x5a);
}

#[test]
fn sregs_round_trip_and_validation() {
    let reg = registry();
    let mut b = backend(&NO_PHYS_ACCESS);
    let mut vmcs = SoftVmcs::new();
    let mut vcpu = vcpu_with(&flat32());
    let image = vcpu.sregs.image;
    run(&mut b, &mut vmcs, &mut vcpu, &reg, &[exit_of(HLT, 0, 1)]).unwrap();
    assert_eq!(vcpu.sregs.image[..SREG_CR0], image[..SREG_CR0]);
    assert_eq!(
        get_u64(&vcpu.sregs.image, SREG_CR0),
        cr0::PE | cr0::ET | cr0::NE
    );

    // CR8 above 15 is refused before anything is written.
    let mut bad = vcpu_with(&flat32());
    put_u64(&mut bad.sregs.image, SREG_CR8, 0x10);
    assert_eq!(
        run(&mut b, &mut vmcs, &mut bad, &reg, &[]),
        Err(Errno::Einval)
    );
    // LMA without paging (Linux `kvm_is_valid_sregs`).
    let mut s = flat32();
    s.efer = efer::LME | efer::LMA;
    let mut bad = vcpu_with(&s);
    assert_eq!(
        run(&mut b, &mut vmcs, &mut bad, &reg, &[]),
        Err(Errno::Einval)
    );
}

fn pae32() -> GuestState {
    GuestState {
        cr0: cr0::PE | cr0::PG | cr0::NE | cr0::ET,
        cr3: 0x2000,
        cr4: cr4::PAE,
        ..flat32()
    }
}

#[test]
fn pae_pdptes_load_from_guest_memory() {
    let reg = registry();
    let mut vmcs = SoftVmcs::new();

    // No guest-memory reader: the PDPTEs cannot be loaded,
    // so the state is refused rather than entered.
    let mut b = backend(&NO_PHYS_ACCESS);
    let mut vcpu = vcpu_with(&pae32());
    assert_eq!(
        run(&mut b, &mut vmcs, &mut vcpu, &reg, &[]),
        Err(Errno::Einval)
    );

    // With guest RAM readable, PDPTE 0 lands in the VMCS.
    let mut mem = vec![0u8; RAM_SIZE as usize];
    mem[0x2000..0x2008].copy_from_slice(&0x3001u64.to_le_bytes());
    let phys: &'static FixturePhys = Box::leak(Box::new(FixturePhys::new(mem)));
    let mut b = backend(phys);
    let mut vmcs = SoftVmcs::new();
    let mut vcpu = vcpu_with(&pae32());
    run(&mut b, &mut vmcs, &mut vcpu, &reg, &[exit_of(HLT, 0, 1)]).unwrap();
    assert_eq!(vmcs_pdptes(&vmcs)[0], 0x3001);
}

#[test]
fn msrs_round_trip_and_fs_base_follows_the_newer_writer() {
    let reg = registry();
    let mut b = backend(&NO_PHYS_ACCESS);
    let mut vmcs = SoftVmcs::new();
    let mut vcpu = vcpu_with(&flat32());
    vcpu.msrs.set(MSR_LSTAR, 0xffff_8000_0000_1000).unwrap();
    vcpu.msrs.set(MSR_SYSENTER_EIP, 0x4000).unwrap();
    run(&mut b, &mut vmcs, &mut vcpu, &reg, &[exit_of(HLT, 0, 1)]).unwrap();
    assert_eq!(vcpu.msrs.get(MSR_LSTAR), Ok(0xffff_8000_0000_1000));
    assert_eq!(vcpu.msrs.get(MSR_SYSENTER_EIP), Ok(0x4000));
    assert_eq!(vcpu.msrs.get(MSR_PAT), Ok(PAT_RESET));

    // KVM_SET_SREGS moves FS base: the unchanged MSR record
    // must not override it.
    put_u64(&mut vcpu.sregs.image, SREG_FS, 0x7000);
    run(&mut b, &mut vmcs, &mut vcpu, &reg, &[exit_of(HLT, 0, 1)]).unwrap();
    assert_eq!(vcpu.msrs.get(MSR_FS_BASE), Ok(0x7000));
    // KVM_SET_MSRS moves it: the MSR wins.
    vcpu.msrs.set(MSR_FS_BASE, 0x9000).unwrap();
    run(&mut b, &mut vmcs, &mut vcpu, &reg, &[exit_of(HLT, 0, 1)]).unwrap();
    assert_eq!(get_u64(&vcpu.sregs.image, SREG_FS), 0x9000);
}

#[test]
fn tsc_scaling_is_refused() {
    let reg = registry();
    let mut b = backend(&NO_PHYS_ACCESS);
    let mut vmcs = SoftVmcs::new();
    let mut vcpu = vcpu_with(&flat32());
    vcpu.tsc.guest_tsc_khz = 1_000_000;
    assert_eq!(
        run(&mut b, &mut vmcs, &mut vcpu, &reg, &[]),
        Err(Errno::Enosys)
    );
}

#[test]
fn cpuid_lookup_honours_the_significant_index_flag() {
    let reg = registry();
    let lookup = |_: u64| None;
    let table = [
        KvmCpuidEntry2 {
            function: 7,
            index: 0,
            flags: KVM_CPUID_FLAG_SIGNIFCANT_INDEX,
            eax: 1,
            ..KvmCpuidEntry2::default()
        },
        KvmCpuidEntry2 {
            function: 7,
            index: 1,
            flags: KVM_CPUID_FLAG_SIGNIFCANT_INDEX,
            eax: 2,
            ..KvmCpuidEntry2::default()
        },
        KvmCpuidEntry2 {
            function: 1,
            index: 0,
            flags: 0,
            ecx: 0x55,
            ..KvmCpuidEntry2::default()
        },
    ];
    let env = VmxEnv {
        cpuid: &table,
        memslots: &reg,
        gpa_to_hpa: &lookup,
        phys: &NO_PHYS_ACCESS,
    };
    assert_eq!(env.cpuid(7, 1).0, 2);
    assert_eq!(env.cpuid(7, 0).0, 1);
    assert_eq!(env.cpuid(1, 9).2, 0x55);
    assert_eq!(env.cpuid(0x4000_0000, 0), (0, 0, 0, 0));
    assert_eq!(env.gpa_kind(0x1000), GpaKind::Ram { writable: true });
    assert_eq!(env.gpa_kind(MMIO_GPA), GpaKind::Mmio);
    let mut buf = [0u8; 4];
    assert!(!env.read_gpa(0x1000, &mut buf));
}

// ── Bridge ──────────────────────────────────────────────────

#[derive(Debug, Default)]
struct FixtureSource {
    next_pa: u64,
    calls: usize,
    fail_on_call: Option<usize>,
    live_pages: usize,
}

impl BridgePageSource for FixtureSource {
    fn alloc_pages(&mut self, pages: usize) -> Option<BridgePages> {
        let call = self.calls;
        self.calls += 1;
        if self.fail_on_call == Some(call) {
            return None;
        }
        if self.next_pa == 0 {
            self.next_pa = 0x1000_0000;
        }
        let pa = self.next_pa;
        self.next_pa += (pages as u64) * 4096;
        self.live_pages += pages;
        let buf = vec![0u64; pages * 512].into_boxed_slice();
        let ptr = Box::leak(buf).as_mut_ptr().cast::<u8>();
        // SAFETY: leaked buffer of `pages * 4096` bytes,
        // exclusively owned until `free_pages` drops it; the
        // PA is invented and nothing here executes VMX.
        Some(unsafe { BridgePages::new(ptr, pa, pages) })
    }

    fn free_pages(&mut self, pages: BridgePages) {
        self.live_pages -= pages.pages();
        // SAFETY: the exact boxed slice leaked in
        // `alloc_pages`, reconstructed once.
        drop(unsafe {
            Box::from_raw(core::ptr::slice_from_raw_parts_mut(
                pages.ptr().cast::<u64>(),
                pages.pages() * 512,
            ))
        });
    }
}

#[derive(Debug, Default)]
struct FakeOps {
    enables: Vec<u32>,
    disables: Vec<u32>,
}

impl VmxCpuOps for FakeOps {
    type State = ();

    fn enable(&mut self, cpu: u32, _region: VmxonPage) -> Result<(), VmxError> {
        self.enables.push(cpu);
        Ok(())
    }

    fn disable(&mut self, cpu: u32, _state: &mut ()) -> Result<(), VmxError> {
        self.disables.push(cpu);
        Ok(())
    }
}

#[derive(Debug, Default)]
struct FakeAlloc {
    live: usize,
}

impl VmxonAllocator for FakeAlloc {
    fn alloc_vmxon(&mut self, _cpu: u32) -> Option<VmxonPage> {
        self.live += 1;
        Some(VmxonPage {
            virt: core::ptr::NonNull::dangling().as_ptr(),
            pa: 0x20_0000,
        })
    }

    fn free_vmxon(&mut self, _cpu: u32, _region: VmxonPage) {
        self.live -= 1;
    }
}

type FixtureBridge = VmxBridge<FixtureSource, FakeOps, FakeAlloc>;

const OPEN: RunGate = RunGate {
    pin_authority: true,
    xsave_areas: true,
};

fn bridge(gate: RunGate) -> FixtureBridge {
    VmxBridge::new_with(
        FixtureSource::default(),
        FakeOps::default(),
        FakeAlloc::default(),
        gate,
        0,
    )
}

#[test]
fn bridge_constructs_vmx_backends_with_unique_vpids() {
    let caps = vmx_caps();
    let host = host_caps();
    let mut b = bridge(RunGate::CLOSED);
    b.create_vcpu(0, 0, None, Some(&caps), &host).unwrap();
    b.create_vcpu(0, 1, None, Some(&caps), &host).unwrap();
    assert_eq!(b.vpid(0, 0), Some(1));
    assert_eq!(b.vpid(0, 1), Some(2));
    assert_eq!(
        b.create_vcpu(0, 0, None, Some(&caps), &host),
        Err(Errno::Eexist)
    );
    // Freed VPIDs are reused.
    assert!(b.remove_vcpu(0, 0));
    b.create_vcpu(1, 0, None, Some(&caps), &host).unwrap();
    assert_eq!(b.vpid(1, 0), Some(1));
    assert_eq!(b.remove_vm(0), 1);
    assert_eq!(b.remove_vm(1), 1);
    assert!(b.is_empty());
    assert_eq!(b.source.live_pages, 0);
}

#[test]
fn bridge_refusals_roll_back() {
    let caps = vmx_caps();
    let host = host_caps();
    let mut b = bridge(RunGate::CLOSED);
    // No virtualization at all.
    assert_eq!(b.create_vcpu(0, 0, None, None, &host), Err(Errno::Enodev));
    // No unrestricted guest: the general-guest vCPU needs it.
    let no_ug = VmxHostCaps {
        msrs: msrs(!narf_arch::x86_64::vmx::proc_secondary::UNRESTRICTED_GUEST),
        ..host
    };
    assert_eq!(
        b.create_vcpu(0, 0, None, Some(&caps), &no_ug),
        Err(Errno::Enodev)
    );
    // Allocation failure part way: everything freed.
    b.source.fail_on_call = Some(1);
    assert_eq!(
        b.create_vcpu(0, 0, None, Some(&caps), &host),
        Err(Errno::Enomem)
    );
    assert_eq!(b.source.live_pages, 0);
    assert!(b.is_empty());
}

#[test]
fn bridge_checkout_holds_vmx_residency_for_the_run() {
    let caps = vmx_caps();
    let host = host_caps();
    let mut b = bridge(RunGate::CLOSED);
    b.create_vcpu(0, 0, None, Some(&caps), &host).unwrap();
    // Gate closed: nothing enabled.
    assert_eq!(
        b.checkout_run(0, 0, 2, &caps).map(|_| ()),
        Err(Errno::Enosys)
    );
    assert_eq!(b.vmx_enabled_cpus(), 0);

    b.set_run_gate(OPEN);
    assert_eq!(
        b.checkout_run(0, 9, 2, &caps).map(|_| ()),
        Err(Errno::Einval)
    );
    let out = b.checkout_run(0, 0, 2, &caps).unwrap();
    assert_eq!(out.cpu(), 2);
    // First residency on CPU 2 flushes the guest TLB.
    assert!(out.tlb_flush_pending());
    assert_eq!(b.vmx_enabled_cpus(), 1);
    assert_eq!(
        b.checkout_run(0, 0, 2, &caps).map(|_| ()),
        Err(Errno::Ebusy)
    );
    b.checkin_run(out).unwrap();
    assert_eq!(b.vmx_enabled_cpus(), 0);
}

#[test]
fn bridge_destroy_while_running_retires_at_checkin() {
    let caps = vmx_caps();
    let host = host_caps();
    let mut b = bridge(OPEN);
    b.create_vcpu(0, 0, None, Some(&caps), &host).unwrap();
    let out = b.checkout_run(0, 0, 0, &caps).unwrap();
    assert!(b.remove_vcpu(0, 0));
    assert!(b.contains(0, 0));
    assert_eq!(
        b.checkout_run(0, 0, 0, &caps).map(|_| ()),
        Err(Errno::Einval)
    );
    b.checkin_run(out).unwrap();
    assert!(!b.contains(0, 0));
    assert_eq!(b.source.live_pages, 0);
    assert_eq!(b.vmx_enabled_cpus(), 0);
}
