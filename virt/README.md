# narf-virt — KVM host support

TCB crate for running guests under NARF with Linux KVM ABI
parity (`/dev/kvm`, API version 12). See
`specification/spec.md` for scope, the implemented-vs-stubbed
ioctl table, and what remains before a first guest.

This slice (P2/P3a foundations, issue #3541) is the userspace
surface + vCPU thread model + interrupt/timer foundations.
Guest execution (VMRUN/VMLAUNCH) is the SVM/VMX lanes behind
`vcpu::VcpuBackend`; second-level paging and the core UAPI
types are #3465. With no backend installed, `KVM_RUN` returns
`ENOSYS` with a `FAIL_ENTRY` exit image — nothing here fakes a
running guest, and nothing has been hardware-validated.
