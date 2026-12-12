# narf-virt — KVM host support

TCB crate for running guests under NARF with Linux KVM ABI
parity (`/dev/kvm`, API version 12). See
`specification/spec.md` for scope, the implemented-vs-stubbed
ioctl table, and what remains before a first guest.

The P2/P3a foundations (#3541) are the userspace surface +
vCPU thread model + interrupt/timer foundations. The
`backend` module wires `KVM_RUN` to the vendor backends:
SVM live path (memslot→NPT sync, state sync, VMRUN loop,
exit translation), VMX exit translation against #3545's
shape with honest `ENOSYS` entry until it merges. With no
backend installed, `KVM_RUN` returns `ENOSYS` with a
`FAIL_ENTRY` exit image — nothing here fakes a running
guest, and nothing has been hardware-validated. The
chardev bridge and pin authority remain before a payload
can run end to end.
