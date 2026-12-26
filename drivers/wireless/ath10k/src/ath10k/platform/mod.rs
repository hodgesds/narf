// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/ath/ath10k/. See LICENSES.md.

//! What ath10k needs from the kernel, under one name in both builds.
//!
//! The driver logic (BMI, firmware/board download, CE, HTC, WMI, HTT and the
//! station radio) is written against a small set of services: locks, an
//! async mutex, a monotonic clock and sleeps, coherent DMA32 memory, task
//! spawning, console output, the PCI function's command/ASPM/config access,
//! firmware lookup and the regulatory domain. Built in, those are the
//! kernel's own crates ([`kernel`], plain re-exports — the built-in driver is
//! unchanged). As a loadable `.ko`, a module can cross only the primitive C
//! KABI, so the same names are provided over `narf-module-rt` and KABI
//! exports ([`kabi`]). Driver files import from here instead of naming a
//! kernel crate, which is what lets one source tree build both ways.
//!
//! The probe binding and the netdev/wiphy glue differ in shape, not just in
//! name; they live in `pci.rs`/`interface.rs` (built in) and
//! `pci_kabi.rs`/`iface_module.rs` (module).

#[cfg(feature = "builtin")]
mod kernel;
#[cfg(feature = "builtin")]
pub use kernel::*;

#[cfg(feature = "module")]
pub(crate) mod kabi;
#[cfg(feature = "module")]
pub use kabi::*;

/// Heap-retain infrequent driver control futures outside their callers,
/// type-erased so polling is indirect and LLVM cannot inline the child's
/// poll state machine into the awaiting parent's frame (#4035). Pure
/// `alloc`/`core`, so one definition serves both builds.
pub mod future_heap {
    use alloc::boxed::Box;
    use core::{
        future::Future,
        pin::Pin,
        task::{Context, Poll},
    };

    /// Construct without polling, then retain the original future and its
    /// cancellation guards in pinned heap storage.
    #[inline(never)]
    pub fn build<'a, F: Future + 'a>(make: impl FnOnce() -> F) -> HeapFuture<'a, F::Output, F> {
        HeapFuture {
            inner: Erased(Box::pin(make())),
            _marker: core::marker::PhantomData,
        }
    }

    /// Type-erased heap future. `F` is retained only as a phantom marker so
    /// this type is `Send`/`Sync` exactly when the erased future is — the
    /// same auto traits `Pin<Box<F>>` had before type erasure (#4035) — while
    /// the future itself lives behind a `dyn` pointer and polls indirectly.
    pub struct HeapFuture<'a, T, F = ()> {
        inner: Erased<'a, T>,
        _marker: core::marker::PhantomData<F>,
    }

    struct Erased<'a, T>(Pin<Box<dyn Future<Output = T> + 'a>>);

    // SAFETY: `Erased` is private and reachable only through `HeapFuture`,
    // whose `PhantomData<F>` gates `Send`/`Sync` on the erased future `F`
    // itself, so moving/sharing a `HeapFuture` moves/shares `F` only when
    // `F: Send`/`F: Sync` allows it. Polling needs `&mut HeapFuture` and
    // dropping needs ownership, so `&HeapFuture` cannot touch the future.
    unsafe impl<T> Send for Erased<'_, T> {}
    // SAFETY: as for `Send`.
    unsafe impl<T> Sync for Erased<'_, T> {}
    // The erased future is heap-pinned behind the box, so moving a
    // `HeapFuture` never moves it, whatever `F`'s own `Unpin` is.
    impl<T, F> Unpin for HeapFuture<'_, T, F> {}

    impl<T, F> HeapFuture<'_, T, F> {
        /// Pin-projection for manual polling, as `Pin::as_mut` was used on
        /// the `pin!`ed futures this type replaces.
        pub fn as_mut(&mut self) -> Pin<&mut Self> {
            Pin::new(self)
        }
    }

    impl<T, F> core::fmt::Debug for HeapFuture<'_, T, F> {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.debug_struct("HeapFuture").finish_non_exhaustive()
        }
    }

    impl<T, F> Future for HeapFuture<'_, T, F> {
        type Output = T;

        // Keep reconstruction/control polling separate under fat LTO too.
        // This indirection is used only outside packet/IRQ fast paths.
        #[inline(never)]
        fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
            self.get_mut().inner.0.as_mut().poll(cx)
        }
    }
}
