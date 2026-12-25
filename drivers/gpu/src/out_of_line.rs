// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Await a large sub-future in its own stack frame.
//!
//! An `async fn` that awaits another inlines the callee's poll into its
//! own, so a display step's poll frame holds every nested step's locals at
//! once: the Navi48 display monitor reached 26 KiB of a 64 KiB task stack
//! that way. `Box::pin(step).await` moves the step's state to the heap but
//! neither stops LLVM inlining its poll (`Pin<Box<F>>::poll` is a direct
//! call) nor keeps the future off the caller's frame: the future is built
//! on the caller's stack (at its full size, tens of KiB for a modeset step)
//! and then moved into the box. [`boxed!`] builds it in a function of its
//! own, called and returned from before the caller awaits, straight into
//! the allocation, and polls it through a function of its own, entered only
//! while the step runs.
//!
//! The inner future is type-erased (`Pin<Box<dyn Future>>`): polling is
//! an indirect call, so the generic wrapper's poll frame no longer
//! carries the child's whole state machine inlined into it (~23 KiB,
//! #4035), and the direct-call worst path cannot chain through it.
use alloc::boxed::Box;
use core::future::Future;
use core::pin::Pin;
use core::task::{Context, Poll};

/// `boxed!(future)`: the future built on the heap out of line and polled
/// out of line. The expression is evaluated in a closure: it may not use
/// `?` or `.await`.
macro_rules! boxed {
    ($fut:expr) => {
        $crate::out_of_line::OutOfLine::build(|| $fut)
    };
}
pub(crate) use boxed;

/// See [`boxed!`].
/// `F` is retained only as a phantom marker so this type is
/// `Send`/`Sync` exactly when the erased future is — the same auto
/// traits `Pin<Box<F>>` had before type erasure (#4035).
#[must_use = "futures do nothing unless awaited"]
pub(crate) struct OutOfLine<'a, T, F = ()>(Erased<'a, T>, core::marker::PhantomData<F>);

struct Erased<'a, T>(Pin<Box<dyn Future<Output = T> + 'a>>);

// SAFETY: `Erased` is private and reachable only through `OutOfLine`,
// whose `PhantomData<F>` gates `Send`/`Sync` on the erased future `F`
// itself. Polling needs `&mut OutOfLine` and dropping needs ownership,
// so `&OutOfLine` cannot touch the future.
unsafe impl<T> Send for Erased<'_, T> {}
// SAFETY: as for `Send`.
unsafe impl<T> Sync for Erased<'_, T> {}
// The erased future is heap-pinned behind the box, so moving an
// `OutOfLine` never moves it, whatever `F`'s own `Unpin` is.
impl<T, F> Unpin for OutOfLine<'_, T, F> {}

impl<'a, T> OutOfLine<'a, T> {
    /// `make`'s future, built in this frame (not the caller's) into a fresh
    /// allocation.
    #[inline(never)]
    pub(crate) fn build<F: Future<Output = T> + 'a>(
        make: impl FnOnce() -> F,
    ) -> OutOfLine<'a, T, F> {
        let mut slot = Box::<F>::new_uninit();
        slot.write(make());
        // SAFETY: `slot` was initialised by the `write` just above.
        OutOfLine(
            Erased(Box::into_pin(unsafe { slot.assume_init() })),
            core::marker::PhantomData,
        )
    }
}

impl<T, F> Future for OutOfLine<'_, T, F> {
    type Output = T;

    #[inline(never)]
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<T> {
        self.0 .0.as_mut().poll(cx)
    }
}
