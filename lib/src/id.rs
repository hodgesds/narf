// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Typed newtype IDs.
//!
//! Eliminates "is this u32 a PID or a CPU id?" confusion at the type level,
//! per `lib/specification/spec.md` §3.5.

/// Defines a typed ID newtype over an unsigned integer repr.
///
/// Gives `Copy`, `Clone`, `PartialEq`, `Eq`, `Hash`, `Debug`, `Display`,
/// `new`, and `raw()` accessor. Construction is `const`-capable.
#[macro_export]
macro_rules! define_typed_id {
    ($(#[$meta:meta])* $vis:vis $name:ident, $repr:ty) => {
        $(#[$meta])*
        #[derive(Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
        #[repr(transparent)]
        $vis struct $name($repr);

        impl $name {
            #[inline]
            pub const fn new(raw: $repr) -> Self { Self(raw) }

            #[inline]
            pub const fn raw(self) -> $repr { self.0 }
        }

        impl core::fmt::Debug for $name {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                write!(f, concat!(stringify!($name), "({})"), self.0)
            }
        }

        impl core::fmt::Display for $name {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                core::fmt::Display::fmt(&self.0, f)
            }
        }
    };
}

define_typed_id!(
    /// CPU identifier. Allocated at Stage-1 BSP bring-up; grows at Stage-2 AP bring-up.
    pub CpuId, u16);

define_typed_id!(
    /// Protection domain identifier. The full authoritative table is in
    /// `security-model/specification/spec.md` §4.1; Stage 1 only uses
    /// `DomainId::FRAME` (0).
    pub DomainId, u8);

define_typed_id!(
    /// Task (kernel-thread / future) identifier.
    pub TaskId, u32);

define_typed_id!(
    /// NUMA node identifier.
    pub NodeId, u16);

define_typed_id!(
    /// IRQ line identifier.
    pub IrqId, u32);

// Reserved `DomainId` constants per security-model/ §4.1. They live on the
// type so every subsystem has a single import path. These are declarations;
// runtime enforcement (PKS / MTE enable) lands in Stage 2.
impl DomainId {
    pub const FRAME: Self = Self::new(0);
    pub const CAPS: Self = Self::new(1);
    pub const MEMORY_MGR: Self = Self::new(2);
    pub const SCHED: Self = Self::new(3);
    /// Host/bus-controller domain (#4011 S4). Reclaimed key 4
    /// from the reserved-but-unused `IPC`: the audit found no
    /// production use of `DomainId::IPC` (name tables only), and
    /// Narf-Ring control structures are a shared seam both
    /// endpoints and the frame must reach, so an exclusive IPC
    /// tag could never be entered around them -- payload buffers
    /// already belong to the producer's domain. CAPS,
    /// MEMORY_MGR and SCHED stay reserved for frame
    /// decomposition (exclusive frame structures), TRACER keeps
    /// observability. USB host controllers (xHCI + legacy
    /// EHCI/OHCI/UHCI), the Thunderbolt/USB4 NHI, the SDIO host
    /// and MEI label their shared transport DMA (rings, contexts,
    /// bounce/shared buffers) with this domain: those buffers
    /// carry every client family's payload, so no single client
    /// domain (net/block/input) can own them without mis-scoping
    /// the others. Client payload staging keeps the client's
    /// label (e.g. tbnet/ASIX net staging stays `DRIVER_0`).
    pub const HOST: Self = Self::new(4);
    pub const TRACER: Self = Self::new(5);
    pub const KEYS: Self = Self::new(6);
    /// ACPI/platform/thermal domain (#4011 S4). Reclaimed key 7
    /// from the reserved-but-unused `OBSERVE`: the audit found no
    /// production use of CAPS/MEMORY_MGR/SCHED/IPC/TRACER/OBSERVE
    /// (name tables and two rights-reading tests only), and
    /// observability merges into `TRACER` (5) — the merge
    /// `docs/FRAME_CONFINEMENT.md` already named — while
    /// CAPS/MEMORY_MGR/SCHED/IPC stay reserved for frame
    /// decomposition. AML evaluation, SCI/_AEI drain, thermal and
    /// platform dispatch declare this domain; namespace/result
    /// objects allocate shared so they escape safely.
    pub const ACPI: Self = Self::new(7);
    pub const USERSPACE_K: Self = Self::new(8);
    pub const DRIVER_0: Self = Self::new(9);
    pub const DRIVER_1: Self = Self::new(10);
    pub const DRIVER_2: Self = Self::new(11);
    pub const DRIVER_3: Self = Self::new(12);
    pub const DRIVER_4: Self = Self::new(13);
    /// The BPF runtime's own PKS/MTE domain. A verified program's JIT'd
    /// native code runs confined to this pkey, so a verifier escape is
    /// contained here instead of reaching FRAME or a driver domain (see
    /// `bpf/specification/domain-confinement.md`). Took the former
    /// `DRIVER_5` slot — the driver pool is now `DRIVER_0..=DRIVER_4` —
    /// because the 16-key hardware budget was full.
    pub const BPF: Self = Self::new(14);
    pub const SCRATCH: Self = Self::new(15);
    /// Frame/TCB confinement key (#4011 S5, docs/FRAME_CONFINEMENT.md).
    ///
    /// Deliberately the same key as `SCRATCH`: slice 1 of frame
    /// confinement reclaims key 15 from the undeclared-module fallback
    /// behind the `frame_confinement` boot gate, and only once that
    /// gate is on may TCB pages be tagged with this key. Until then
    /// the two names alias and nothing may tag a page `FRAME_TCB` --
    /// a `SCRATCH` module would be allowed into it by `enter_domain`.
    /// The alias is transitional, not a second allocation: the
    /// 16-key budget stays full.
    pub const FRAME_TCB: Self = Self::new(15);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn typed_ids_are_transparent() {
        assert_eq!(core::mem::size_of::<CpuId>(), core::mem::size_of::<u16>());
        assert_eq!(core::mem::size_of::<DomainId>(), core::mem::size_of::<u8>());
        assert_eq!(core::mem::size_of::<TaskId>(), core::mem::size_of::<u32>());
    }

    #[test]
    fn domain_constants_match_table() {
        // security-model/ §4.1 — fully spelled out as an integration guard.
        assert_eq!(DomainId::FRAME.raw(), 0);
        assert_eq!(DomainId::SCRATCH.raw(), 15);
        // #4011 S5 slice 1: FRAME_TCB reclaims SCRATCH's key; the
        // alias is the transition state, gated in modules::domain.
        assert_eq!(DomainId::FRAME_TCB.raw(), 15);
        assert_eq!(DomainId::FRAME_TCB, DomainId::SCRATCH);
    }
}
