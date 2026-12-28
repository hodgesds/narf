# FRAME-close verification

The pilot dispatch (`narf_scheduler::frame_close::dispatch_pilot`,
NVMe completion unit in `drivers/nvme/src/imp/boundary.rs`) runs
one bounded work unit with FRAME closed on PKS: domain-keyed
stack, domain slab grant, copy-typed boundary values, enumerated
ABI crossings, built-in fault containment with quarantine.

## Instrument

Opt-in with the `frame_close_verify` kernel command-line flag
(`frame::x86_64::tcb::frame_close_verify_requested`). The fixture
is the kernel test `frame/frame-close`
(`smoke_frame_close_trap_delivery`), which runs in CI under QEMU
TCG and is the same instrument for the PKS-silicon run: boot the
kernel-test image with `frame_close_verify` on the command line
and capture serial.

Steps, one structured line each
(`frame-close-verify: step=<name> result=...`):

1. `ist-swap` — gated entry's trap-stack swap installs
   domain-keyed tops for rsp0 and IST1–5 (NMI, #DF, #MC, #VC,
   #DB); each top is asserted keyed to the pilot domain. #MC is
   not injectable on demand; its entry is the same paranoid/IST
   path as NMI, and this step pins its stack.
2. `irq-nmi-closed` — inside the FRAME-closed scope, a fixed IPI
   (IRQ, handler declared in the pilot domain) and a self-NMI
   are injected by raw ICR writes (registers/MMIO only — the
   helper paths read FRAME statics the closed scope denies) and
   must both be delivered and handled before the unit completes.
3. `deliberate-fault` — a deliberate FRAME-keyed load inside the
   closed scope faults `PF_PK`, is contained by the built-in
   fault guard (recovery widens PKRS before touching FRAME
   memory), and quarantines the domain.
4. `verdict` — `PASS`, or the failing step named.

Where PKS is inactive (PCID fallback, MTE, no backend) the
fixture skips and dispatch refuses closure explicitly with
`BackendCannotClose`: PCID clones share the FRAME slots and MTE
has no per-key rights register, so neither can express denying
FRAME while keeping the domain. That refusal is the complete
behaviour on those backends, not a silent FRAME-open scope.

## Hardware run

PKS silicon is Sapphire Rapids+ Intel server today; AMD parts
(including Ryzen laptops) have no PKS and the correct verdict
there is SKIP. Boot the kernel-test image with
`frame_close_verify`, serial captured, no `nosmp` on the first
run (AP GS-block tagging is part of what is being verified: each
AP's GS block lives on a dedicated page tagged `FRAME_TCB` at
bring-up, and a tagging failure clears the live verification so
the gate refuses instead of closing over an untagged table).
Expected serial lines are the four steps above ending in
`step=verdict result=PASS`.
