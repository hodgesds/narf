# Linux KVM UAPI

`narf-linux-kvm-uapi` contains the `no_std` Rust representation of the Linux
`/dev/kvm` wire ABI (core surface: API version, VM/vCPU creation, user
memory regions, `KVM_RUN`/`struct kvm_run`, `KVM_GET/SET_REGS/SREGS`) used
by NARF's userspace compatibility layer. Types and constants only — this
crate does not implement `/dev/kvm`, and no device node exists yet.
See `specification/spec.md` for scope and provenance.
