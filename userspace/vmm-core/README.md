# userspace/vmm-core — minimal VMM core

Pure-logic half of the minimal VMM (`userspace/narf-vmm`), in the
`userspace/login-core` pattern: `no_std` for the userspace target,
host-testable with `cargo test` in this directory, no syscalls.

- 16550 serial device model (COM1 `0x3F8`, plus the `0xE9`
  debugcon): THR emits, LSR polls succeed, DLAB divisor, IER/LCR/
  MCR/SCR store-and-read-back, RX queue. No interrupt generation —
  the skeleton has no irqchip.
- Exit-reason dispatch over `struct kvm_run` from
  `narf-linux-kvm-uapi` (#3465): IO, MMIO, HYPERCALL, HLT,
  SHUTDOWN, FAIL_ENTRY, EXCEPTION, INTERNAL_ERROR, SYSTEM_EVENT,
  RDMSR/WRMSR, MEMORY_FAULT, and the notification exits. Unmodelled
  exits are terminal errors, never silent continues.
- Payload loader (flat binary at GPA `0x1000`, bounds-checked), the
  built-in payload assembler (serial out → `VMMCALL`/`VMCALL` →
  `HLT`), and the initial regs/sregs contract (flat 32-bit
  protected mode, paging off).
- `MockBackend`: scripted exits fixture-validating the whole
  dispatch loop without `/dev/kvm`, which is not wired yet (#3544).

Refs #3436, #3548. Hardware untested.
