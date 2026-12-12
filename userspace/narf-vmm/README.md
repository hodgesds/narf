# userspace/narf-vmm — minimal VMM

Runs the payload guest (serial IO → `VMMCALL`/`VMCALL` → `HLT`)
over `/dev/kvm`, against the Linux KVM ABI types in
`compat/linux-kvm-uapi` (#3465). All exit semantics live in
`userspace/vmm-core`; this binary is only fds, ioctls and mmaps,
following the userspace tool conventions (isolated workspace,
`no_std`/`no_main`, `narf-libc`, raw `SYS_IOCTL` like getty).

```text
narf-vmm [--mock] [PAYLOAD]
```

- No argument: the built-in payload (prints
  `narf-vmm: hello from guest` through the emulated COM1).
- `PAYLOAD`: flat binary loaded at GPA `0x1000`, entered there in
  flat 32-bit protected mode with 1 MiB of guest RAM.
- `--mock`: scripted backend with the payload exit shape — the
  mode that works today, since `/dev/kvm` is not wired yet
  (#3544). The real path fails honestly with the errno when the
  device is absent; it never fabricates a guest.

Exit codes: 0 guest halted, 1 usage/payload error, 2 guest
shutdown/reset, 3 unmodelled exit or budget exhausted,
4 `/dev/kvm` setup failure.

Not yet: irqchip/interrupt injection, MMIO devices, long-mode
payload contract, ELF/bzImage loading, SMP, virtio. Those are the
P3 programme (#3436); this skeleton is the P2 exit-criteria VMM.
Not wired into the EFI image build yet. Hardware untested.

Refs #3436, #3548.
