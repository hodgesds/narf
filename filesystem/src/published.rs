// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Callbacks that a sysfs or debugfs file keeps for its publisher.
//!
//! A driver publishes an attribute from its own protection domain: what
//! the callback captures is in that domain's memory. Whoever reads the
//! file runs the callback, and whoever drops the last reference frees
//! what it captured: a system call, a uevent, another driver. A
//! [`Published`] callback therefore remembers the domain it was published
//! from, runs there, and is dropped there. The box around it is shared
//! memory ([`narf_lib::sync::shared_arc`]), and so is the text that it
//! hands back ([`Published::text`]).
//!
//! A publisher that runs as the kernel (FRAME, or the kernel side of a
//! system call) has no memory of its own, so its callback runs as the
//! caller, as before.
//!
//! The scope is a nested crossing
//! ([`narf_scheduler::domain_scope::NestedDomainScope`]): on a stackful
//! task it is task context, and a callback may wait. The buffer that a
//! callback fills or reads is its caller's and has to be reachable from
//! the publisher's domain, as every buffer of the VFS is.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_lib::id::DomainId;
use narf_lib::sync::{shared_arc, with_shared_alloc};
use narf_scheduler::domain_scope::NestedDomainScope;

use crate::{FsError, FsFuture};

/// The domain whose memory a callback made now may hold, if it is one
/// with memory of its own.
pub(crate) fn publisher() -> Option<DomainId> {
    let domain = DomainId::new(narf_arch::current_domain_byte() & 0xF);
    (domain != DomainId::FRAME && domain != DomainId::USERSPACE_K).then_some(domain)
}

/// A callback and the protection domain that it was published from.
pub(crate) struct Published<F> {
    /// `None` only while [`Drop`] runs.
    callback: Option<F>,
    publisher: Option<DomainId>,
}

impl<F> core::fmt::Debug for Published<F> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Published")
            .field("publisher", &self.publisher)
            .finish_non_exhaustive()
    }
}

impl<F> Published<F> {
    /// `callback`, published from the current domain.
    pub(crate) fn new(callback: F) -> Self {
        Self {
            callback: Some(callback),
            publisher: publisher(),
        }
    }

    /// Run `call` on the callback in the publisher's domain. What it
    /// returns must hold no memory of that domain.
    pub(crate) fn run<R>(&self, call: impl FnOnce(&F) -> R) -> R {
        let _scope = self.publisher.map(NestedDomainScope::enter);
        call(self.callback.as_ref().expect("there until the drop"))
    }

    /// [`Self::run`] for a callback that renders text: the reader gets a
    /// copy in shared memory.
    pub(crate) fn text(
        &self,
        call: impl FnOnce(&F) -> Result<String, FsError>,
    ) -> Result<String, FsError> {
        self.run(|callback| {
            let text = call(callback)?;
            Ok(match self.publisher {
                Some(_) => shared_text(&text),
                None => text,
            })
        })
    }

    /// [`Self::text`] for a callback whose text comes later: every poll of
    /// its future, and the drop, are in the publisher's domain too.
    pub(crate) fn text_async(
        &self,
        call: impl FnOnce(&F) -> FsFuture<'static, String>,
    ) -> FsFuture<'static, String> {
        self.later(call, |text| shared_text(&text))
    }

    /// [`Self::text_async`] for a callback that gives bytes.
    pub(crate) fn bytes_async(
        &self,
        call: impl FnOnce(&F) -> FsFuture<'static, Vec<u8>>,
    ) -> FsFuture<'static, Vec<u8>> {
        self.later(call, |bytes| with_shared_alloc(|| bytes.clone()))
    }

    /// What `call` gives later, copied by `share` into shared memory.
    fn later<T: Send + 'static>(
        &self,
        call: impl FnOnce(&F) -> FsFuture<'static, T>,
        share: fn(T) -> T,
    ) -> FsFuture<'static, T> {
        let Some(publisher) = self.publisher else {
            return self.run(call);
        };
        self.run(|callback| {
            let content = call(callback);
            let content = Box::pin(async move { Ok::<_, FsError>(share(content.await?)) });
            crate::ioctl_domain::scope_future(publisher, content)
        })
    }
}

/// A copy of `text` in shared memory.
fn shared_text(text: &str) -> String {
    with_shared_alloc(|| String::from(text))
}

impl<F> Drop for Published<F> {
    fn drop(&mut self) {
        let _scope = self.publisher.map(NestedDomainScope::enter);
        drop(self.callback.take());
    }
}

/// `show` of a text attribute, as a file keeps it.
pub(crate) fn show<F>(show: F) -> Arc<dyn Fn() -> Result<String, FsError> + Send + Sync>
where
    F: Fn() -> Result<String, FsError> + Send + Sync + 'static,
{
    let show = Published::new(show);
    shared_arc(move || show.text(|show| show()))
}

/// `show` of an attribute that may hold any bytes, as a file keeps it.
pub(crate) type ShowBytes = Arc<dyn Fn() -> Result<Vec<u8>, FsError> + Send + Sync>;

/// A [`ShowBytes`] that runs `show` in the domain of its publisher.
pub(crate) fn show_bytes<F>(show: F) -> ShowBytes
where
    F: Fn() -> Result<Vec<u8>, FsError> + Send + Sync + 'static,
{
    let show = Published::new(show);
    shared_arc(move || {
        show.run(|callback| {
            let bytes = callback()?;
            Ok(match show.publisher {
                Some(_) => with_shared_alloc(|| bytes.as_slice().to_vec()),
                None => bytes,
            })
        })
    })
}

/// `store` of an attribute, as a file keeps it.
pub(crate) type Store = Arc<dyn Fn(&[u8]) -> Result<(), FsError> + Send + Sync>;
/// `read` of a binary attribute, as a file keeps it.
pub(crate) type Read<O, R> = Arc<dyn Fn(O, &mut [u8]) -> R + Send + Sync>;
/// `write` of a binary attribute, as a file keeps it.
pub(crate) type Write<R> = Arc<dyn Fn(u64, &[u8]) -> R + Send + Sync>;

/// A [`Store`] that runs `store` in the domain of its publisher.
pub(crate) fn store<F>(store: F) -> Store
where
    F: Fn(&[u8]) -> Result<(), FsError> + Send + Sync + 'static,
{
    let store = Published::new(store);
    shared_arc(move |data: &[u8]| store.run(|store| store(data)))
}

/// A [`Read`] that runs `read` in the domain of its publisher.
pub(crate) fn read<F, O, R>(read: F) -> Read<O, R>
where
    F: Fn(O, &mut [u8]) -> R + Send + Sync + 'static,
    O: 'static,
    R: 'static,
{
    let read = Published::new(read);
    shared_arc(move |offset: O, buf: &mut [u8]| read.run(|read| read(offset, buf)))
}

/// A [`Write`] that runs `write` in the domain of its publisher.
pub(crate) fn write<F, R>(write: F) -> Write<R>
where
    F: Fn(u64, &[u8]) -> R + Send + Sync + 'static,
    R: 'static,
{
    let write = Published::new(write);
    shared_arc(move |offset: u64, data: &[u8]| write.run(|write| write(offset, data)))
}
