# virt — in-kernel irqchip (P3b) specification

Programme: tracker #3436. This slice: #3547 (KVM wiring lane B,
Daniel 2026-12-12). P3a userspace irqchip: #3544. Code:
`virt/src/irqchip.rs`. Hardware untested.

## Honesty constraint

Models landing flips nothing user-visible: `CREATE_IRQCHIP`
stays `ENOSYS` in dispatch and `KVM_CAP_IRQCHIP`/`KVM_CAP_PIT`/
`KVM_CAP_PIT2` stay 0 until guest-visible delivery works end
to end (exit-path MMIO/PIO routing into these models, LAPIC
injection at guest entry, then APICv/AVIC). Advertising an
irqchip that cannot deliver would break VMMs that trust the
capability.

## Provenance

Ioctl numbers/caps/wire sizes probe-verified against system
UAPI headers 2026-12-12 (`kvm_irqchip` 520 B, `kvm_pic_state`
16 B, `kvm_ioapic_state` 216 B, `kvm_lapic_state` 1024 B,
`kvm_pit_config` 64 B, `kvm_pit_state2` 112 B; note
`KVM_SET_IRQCHIP` is `_IOR` in Linux, a historical quirk kept
as-is). LAPIC map: Intel SDM Vol. 3 Ch. 12. IOAPIC: 82093AA.
PIC: 8259A + PIIX ELCR. PIT: 8254, 1.193182 MHz.

## Modelled

- `CREATE_IRQCHIP`: once-only (`EEXIST` on repeat), PIC
  master/slave + IOAPIC + per-vCPU LAPIC, default GSI routing
  (GSI 0..24 → IOAPIC pins; GSI 0..8 excl. cascade → PIC
  master; GSI 8..16 → PIC slave). **Integration conflict:**
  Linux default routing has multiple entries per GSI; #3544's
  `set_routing` rejects duplicate GSIs. Relax for irqchip
  routes at integration; do not silently pick a winner here.
- LAPIC: xAPIC MMIO register file, SVR software enable,
  IRR/ISR/TMR, PPR priority, EOI with level/edge report for
  IOAPIC broadcast, ICR decode (dest/mode/logical/shorthand),
  physical + logical-flat destination match, LVT/timer regs,
  `kvm_lapic_state` save/restore. Cluster logical model not
  modelled (no-match, recorded).
- IOAPIC: IOREGSEL/IOWIN, ID/VER (max pin 23), redirection
  table with mask/polarity/trigger/remote-IRR, edge vs level
  delivery, EOI redelivery while asserted, unmask-delivers,
  `kvm_ioapic_state` save/restore.
- PIC pair: ICW1-4 init, OCW1 mask, OCW2 EOI/rotation,
  OCW3 read select/special mask, cascade IRQ2, ELCR
  edge/level per line, priority rotation, auto-EOI,
  `kvm_pic_state` save/restore. Poll mode and SFNM slave
  priority refinement not modelled.
- PIT: `CREATE_PIT2` validation (only `SPEAKER_DUMMY` flag,
  zero pad, once-only), channels 0-2, modes 0/2/3 fully and
  1/4/5 as one-shot OUT, lo/hi access, latch + read-back
  count, BCD reload, gate freeze, explicit tick advance
  (model owns no clock), IRQ0 edge count, period in ns.
  Status latch not modelled.
- GET/SET_IRQCHIP per chip id (0 master, 1 slave, 2 IOAPIC);
  SET before CREATE → `EINVAL`.

## Remainder

Exit-path routing (MMIO 0xFEE00000/0xFEC00000, PIO
0x20/0x21/0xA0/0xA1/0x40-0x43/0x4D0/0x4D1) from the VMX/SVM
backends into these models; LAPIC timer expiry driving LVT
timer delivery; APICv/AVIC posted interrupts; split irqchip;
`KVM_CAP_IRQCHIP`/`PIT2` flip with delivery; ELCR mask wiring
from the machine model; MSI destination decoding through
LAPIC `dest_matches` (closes #3544's vCPU-0 MSI queueing).
