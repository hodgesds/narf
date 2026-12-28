// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Scheduler-local containers over the TCB arena (#5565).
//!
//! `narf_lib::tcb_arena` provides the sized primitives
//! ([`TcbVec`], `TcbBox`, [`TcbArc`], `TcbDeque`, `TcbString`).
//! The scheduler's cross-domain structures need three shapes
//! those do not cover directly, all built here on arena storage
//! so a buffer is never keyed to the domain that happened to
//! spawn, wake, register, or grow it:
//!
//! - [`ArenaDeque`]: the runqueue shape. `TcbDeque` has no
//!   `iter_mut`/`remove(index)`/`front_mut`, which the pick and
//!   migration paths need, so this is the same ring over a
//!   `TcbVec` buffer with the full `VecDeque` surface the
//!   scheduler uses.
//! - [`ArenaMap`]: the registry shape that used to be a
//!   `BTreeMap`. Sorted `TcbVec` entries: binary-search lookup,
//!   insert/remove shift. Registry writes are cold (cgroup
//!   config, quota groups, user controls, PSI chains, NUMA
//!   mems); lookups keep their `O(log n)`.
//! - [`ArenaFuture`] / [`ArenaDyn`]: erased trait objects
//!   (`dyn Future`, `dyn Scheduler`, …). `TcbBox`/`TcbArc` are
//!   sized-only, so the concrete value is written into an
//!   arena buffer (`TcbVec` of 64-byte-aligned chunks) and
//!   reached through a fat pointer / poll-drop vtable. The
//!   buffer — the only allocation — is arena-backed; growth
//!   never happens after construction, so nothing can be
//!   re-keyed by a later domain either.

use core::fmt;
use core::future::Future;
use core::marker::PhantomData;
use core::mem::MaybeUninit;
use core::pin::Pin;
use core::task::{Context, Poll};

use narf_lib::tcb_arena::{TcbArc, TcbVec};

/// One arena chunk: 64-byte aligned so any future / policy
/// object the scheduler erases (alignment ≤ 64) fits.
#[derive(Clone, Copy)]
#[repr(align(64))]
// The bytes are the erased object's storage, reached through
// the buffer pointer, never through this field.
#[allow(dead_code)]
struct Chunk([u8; 64]);

type ArenaBuf = TcbVec<MaybeUninit<Chunk>>;

/// Arena buffer with room for `size` bytes at `align` (≤ 64).
/// The returned buffer never grows after this, so a pointer
/// into it is stable for the buffer's life.
fn arena_buf(size: usize, align: usize) -> ArenaBuf {
    assert!(align <= 64, "arena erased object alignment over 64");
    let mut buf = ArenaBuf::new();
    buf.resize_with(size.div_ceil(64), MaybeUninit::uninit);
    buf
}

fn buf_ptr(buf: &mut ArenaBuf) -> *mut u8 {
    // An empty buffer's dangling pointer carries Chunk's
    // alignment, which is what a ZST value needs.
    buf.as_mut_slice().as_mut_ptr().cast()
}

// ── erased future ────────────────────────────────────────────

type PollFn = unsafe fn(*mut (), &mut Context<'_>) -> Poll<()>;
type DropFn = unsafe fn(*mut ());

unsafe fn poll_erased<F: Future<Output = ()>>(ptr: *mut (), cx: &mut Context<'_>) -> Poll<()> {
    // SAFETY: `ptr` holds the live `F` written at construction;
    // it never moves (arena buffer) and is polled only here.
    unsafe { Pin::new_unchecked(&mut *ptr.cast::<F>()).poll(cx) }
}

unsafe fn drop_erased<T>(ptr: *mut ()) {
    // SAFETY: `ptr` holds the live `T` written at construction,
    // dropped exactly once by the owning erased object.
    unsafe { core::ptr::drop_in_place(ptr.cast::<T>()) }
}

/// A pinned, erased task future whose storage is in the TCB
/// arena: the `Pin<Box<dyn Future>>` replacement for task
/// slots, `KernelTask`, and work futures. The spawner's domain
/// therefore never keys the future the FRAME executor polls.
pub struct ArenaFuture {
    buf: ArenaBuf,
    ptr: *mut (),
    poll: PollFn,
    drop: DropFn,
}

// SAFETY: the erased future is `Send` (constructor bound) and
// is only ever polled/dropped through `&mut self`.
unsafe impl Send for ArenaFuture {}

impl ArenaFuture {
    pub fn new<F: Future<Output = ()> + Send + 'static>(future: F) -> Self {
        let mut buf = arena_buf(core::mem::size_of::<F>(), core::mem::align_of::<F>());
        let ptr = buf_ptr(&mut buf).cast::<()>();
        // SAFETY: buffer has room for `F` at its alignment.
        unsafe { ptr.cast::<F>().write(future) };
        Self {
            buf,
            ptr,
            poll: poll_erased::<F>,
            drop: drop_erased::<F>,
        }
    }

    pub fn poll(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        // SAFETY: constructor contract above.
        unsafe { (self.poll)(self.ptr, cx) }
    }

    /// Whether the future's storage is arena-backed (false only
    /// for a pre-install fallback buffer or a ZST future).
    pub fn is_arena_backed(&self) -> bool {
        self.buf.is_arena_backed()
    }
}

impl fmt::Debug for ArenaFuture {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ArenaFuture").finish_non_exhaustive()
    }
}

impl Drop for ArenaFuture {
    fn drop(&mut self) {
        // SAFETY: constructor contract above; the arena buffer
        // itself is returned by the field drop after this.
        unsafe { (self.drop)(self.ptr) }
    }
}

// ── erased trait object ──────────────────────────────────────

/// An erased trait object (`dyn Scheduler`, `dyn
/// DonationPolicy`, `dyn StealStrategy`) in arena storage:
/// the `Box<dyn Trait>` replacement for installed policies,
/// which are registered from one domain and invoked from
/// FRAME dispatch and foreign domains alike.
pub struct ArenaDyn<T: ?Sized> {
    buf: ArenaBuf,
    ptr: *mut T,
    drop: DropFn,
}

// SAFETY: as `ArenaFuture`, with the trait object's own
// auto-trait bounds carried through `T`.
unsafe impl<T: ?Sized + Send> Send for ArenaDyn<T> {}
// SAFETY: shared access only exposes `&T`.
unsafe impl<T: ?Sized + Sync> Sync for ArenaDyn<T> {}

impl<T: ?Sized> ArenaDyn<T> {
    /// Erase `value`. `coerce` names the unsizing
    /// (`|s| s as &mut dyn Scheduler`); it is only ever called
    /// on the value in its arena buffer, to mint the fat
    /// pointer.
    pub fn new<S>(value: S, coerce: fn(&mut S) -> &mut T) -> Self {
        let mut buf = arena_buf(core::mem::size_of::<S>(), core::mem::align_of::<S>());
        let raw = buf_ptr(&mut buf).cast::<S>();
        // SAFETY: buffer has room for `S` at its alignment.
        unsafe { raw.write(value) };
        // SAFETY: `raw` now holds the live `S`.
        let ptr = coerce(unsafe { &mut *raw }) as *mut T;
        Self {
            buf,
            ptr,
            drop: drop_erased::<S>,
        }
    }

    pub fn is_arena_backed(&self) -> bool {
        self.buf.is_arena_backed()
    }
}

impl<T: ?Sized> AsRef<T> for ArenaDyn<T> {
    fn as_ref(&self) -> &T {
        // SAFETY: `ptr` is the fat pointer minted at
        // construction over the live value in `buf`.
        unsafe { &*self.ptr }
    }
}

impl<T: ?Sized> core::ops::Deref for ArenaDyn<T> {
    type Target = T;
    fn deref(&self) -> &T {
        <Self as AsRef<T>>::as_ref(self)
    }
}

impl<T: ?Sized> core::ops::DerefMut for ArenaDyn<T> {
    fn deref_mut(&mut self) -> &mut T {
        // SAFETY: as `as_ref`, with `&mut self` exclusivity.
        unsafe { &mut *self.ptr }
    }
}

impl<T: ?Sized> fmt::Debug for ArenaDyn<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ArenaDyn").finish_non_exhaustive()
    }
}

impl<T: ?Sized> Drop for ArenaDyn<T> {
    fn drop(&mut self) {
        // SAFETY: constructor contract; buffer field drop
        // returns the arena storage after the value drops.
        unsafe { (self.drop)(self.ptr.cast::<()>()) }
    }
}

/// Shared erased trait object: the `Arc<dyn Trait>`
/// replacement. Both the refcount block (`TcbArc`) and the
/// payload buffer (`ArenaDyn`) are arena-backed.
pub type ArenaArcDyn<T> = TcbArc<ArenaDyn<T>>;

pub fn arena_arc_dyn<T: ?Sized, S>(value: S, coerce: fn(&mut S) -> &mut T) -> ArenaArcDyn<T> {
    TcbArc::new(ArenaDyn::new(value, coerce))
}

// ── runqueue deque ───────────────────────────────────────────

/// FIFO ring over an arena buffer: the `VecDeque` replacement
/// for `READY` / `WAKE_INBOX`. Growth copies into a fresh
/// arena buffer in logical order; the caller's domain never
/// keys the queue at birth or on growth.
pub struct ArenaDeque<T> {
    buf: TcbVec<MaybeUninit<T>>,
    head: usize,
    len: usize,
}

// SAFETY: owns its elements exactly like `VecDeque`.
unsafe impl<T: Send> Send for ArenaDeque<T> {}
// SAFETY: shared access only exposes `&T`.
unsafe impl<T: Sync> Sync for ArenaDeque<T> {}

impl<T> ArenaDeque<T> {
    pub const fn new() -> Self {
        Self {
            buf: TcbVec::new(),
            head: 0,
            len: 0,
        }
    }

    /// Ring with room for `capacity` elements, allocated now
    /// (the READY/WAKE_INBOX growth paths build the fresh ring
    /// outside the queue lock, then swap it in).
    pub fn with_capacity(capacity: usize) -> Self {
        let mut buf: TcbVec<MaybeUninit<T>> = TcbVec::new();
        buf.resize_with(capacity, MaybeUninit::uninit);
        Self {
            buf,
            head: 0,
            len: 0,
        }
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn capacity(&self) -> usize {
        self.buf.len()
    }

    pub fn is_arena_backed(&self) -> bool {
        self.buf.is_arena_backed()
    }

    fn slot(&self, index: usize) -> usize {
        (self.head + index) % self.buf.len()
    }

    fn grow_if_full(&mut self) {
        if self.len < self.buf.len() {
            return;
        }
        let new_cap = (self.buf.len() * 2).max(8);
        let mut next: TcbVec<MaybeUninit<T>> = TcbVec::new();
        next.resize_with(new_cap, MaybeUninit::uninit);
        for i in 0..self.len {
            // SAFETY: logical elements are initialised.
            let value = unsafe { self.buf.as_slice()[self.slot(i)].assume_init_read() };
            next.as_mut_slice()[i].write(value);
        }
        self.buf = next;
        self.head = 0;
    }

    pub fn get(&self, index: usize) -> Option<&T> {
        if index >= self.len {
            None
        } else {
            // SAFETY: logical element is initialised.
            Some(unsafe { self.buf.as_slice()[self.slot(index)].assume_init_ref() })
        }
    }

    pub fn get_mut(&mut self, index: usize) -> Option<&mut T> {
        if index >= self.len {
            return None;
        }
        let slot = self.slot(index);
        // SAFETY: logical element is initialised; `&mut self`
        // exclusivity.
        Some(unsafe { self.buf.as_mut_slice()[slot].assume_init_mut() })
    }

    pub fn front(&self) -> Option<&T> {
        self.get(0)
    }

    pub fn front_mut(&mut self) -> Option<&mut T> {
        self.get_mut(0)
    }

    pub fn back(&self) -> Option<&T> {
        self.len.checked_sub(1).and_then(|i| self.get(i))
    }

    pub fn back_mut(&mut self) -> Option<&mut T> {
        self.len.checked_sub(1).and_then(move |i| self.get_mut(i))
    }

    pub fn push_back(&mut self, value: T) {
        self.grow_if_full();
        let slot = self.slot(self.len);
        self.buf.as_mut_slice()[slot].write(value);
        self.len += 1;
    }

    pub fn push_front(&mut self, value: T) {
        self.grow_if_full();
        let cap = self.buf.len();
        self.head = (self.head + cap - 1) % cap;
        let head = self.head;
        self.buf.as_mut_slice()[head].write(value);
        self.len += 1;
    }

    pub fn pop_front(&mut self) -> Option<T> {
        if self.len == 0 {
            return None;
        }
        // SAFETY: head slot is initialised.
        let value = unsafe { self.buf.as_slice()[self.head].assume_init_read() };
        self.head = (self.head + 1) % self.buf.len();
        self.len -= 1;
        Some(value)
    }

    pub fn pop_back(&mut self) -> Option<T> {
        if self.len == 0 {
            return None;
        }
        let slot = self.slot(self.len - 1);
        // SAFETY: tail slot is initialised.
        let value = unsafe { self.buf.as_slice()[slot].assume_init_read() };
        self.len -= 1;
        Some(value)
    }

    /// Insert at `index`, shifting the nearer side (the
    /// `VecDeque::insert` cost shape). Panics out of bounds.
    pub fn insert(&mut self, index: usize, value: T) {
        assert!(index <= self.len, "ArenaDeque::insert out of bounds");
        if index == 0 {
            self.push_front(value);
            return;
        }
        if index == self.len {
            self.push_back(value);
            return;
        }
        self.grow_if_full();
        if index <= self.len / 2 {
            // Shift the head segment one slot towards the head.
            let cap = self.buf.len();
            self.head = (self.head + cap - 1) % cap;
            for i in 0..index {
                // SAFETY: moving initialised elements within the
                // ring; source/destination are distinct slots.
                let moved = unsafe { self.buf.as_slice()[self.slot(i + 1)].assume_init_read() };
                let dst = self.slot(i);
                self.buf.as_mut_slice()[dst].write(moved);
            }
        } else {
            for i in (index..self.len).rev() {
                // SAFETY: as above.
                let moved = unsafe { self.buf.as_slice()[self.slot(i)].assume_init_read() };
                let dst = self.slot(i + 1);
                self.buf.as_mut_slice()[dst].write(moved);
            }
        }
        let slot = self.slot(index);
        self.buf.as_mut_slice()[slot].write(value);
        self.len += 1;
    }

    /// Remove at `index`, shifting the nearer side. `None`
    /// out of bounds, like `VecDeque::remove`.
    pub fn remove(&mut self, index: usize) -> Option<T> {
        if index >= self.len {
            return None;
        }
        if index == 0 {
            return self.pop_front();
        }
        if index == self.len - 1 {
            return self.pop_back();
        }
        // SAFETY: index is in bounds.
        let value = unsafe { self.buf.as_slice()[self.slot(index)].assume_init_read() };
        if index <= self.len / 2 {
            for i in (0..index).rev() {
                // SAFETY: moving initialised elements within the
                // ring over the vacated slot.
                let moved = unsafe { self.buf.as_slice()[self.slot(i)].assume_init_read() };
                let dst = self.slot(i + 1);
                self.buf.as_mut_slice()[dst].write(moved);
            }
            self.head = (self.head + 1) % self.buf.len();
        } else {
            for i in index + 1..self.len {
                // SAFETY: as above.
                let moved = unsafe { self.buf.as_slice()[self.slot(i)].assume_init_read() };
                let dst = self.slot(i - 1);
                self.buf.as_mut_slice()[dst].write(moved);
            }
        }
        self.len -= 1;
        Some(value)
    }

    pub fn clear(&mut self) {
        while self.pop_front().is_some() {}
    }

    pub fn retain(&mut self, mut keep: impl FnMut(&T) -> bool) {
        let mut kept = ArenaDeque::new();
        while let Some(value) = self.pop_front() {
            if keep(&value) {
                kept.push_back(value);
            }
        }
        *self = kept;
    }

    /// Drain the whole queue front-first (the only range the
    /// scheduler drains; a partial range panics rather than
    /// silently draining the wrong span).
    pub fn drain(&mut self, range: impl core::ops::RangeBounds<usize>) -> ArenaDrain<'_, T> {
        use core::ops::Bound;
        let start = match range.start_bound() {
            Bound::Included(&n) => n,
            Bound::Excluded(&n) => n + 1,
            Bound::Unbounded => 0,
        };
        let end = match range.end_bound() {
            Bound::Included(&n) => n + 1,
            Bound::Excluded(&n) => n,
            Bound::Unbounded => self.len,
        };
        assert!(
            start == 0 && end == self.len,
            "ArenaDeque::drain is whole-queue only"
        );
        ArenaDrain { deque: self }
    }

    pub fn iter(&self) -> ArenaIter<'_, T> {
        ArenaIter {
            deque: self,
            index: 0,
            end: self.len,
        }
    }

    pub fn iter_mut(&mut self) -> ArenaIterMut<'_, T> {
        ArenaIterMut {
            ptr: self.buf.as_mut_slice().as_mut_ptr(),
            cap: self.buf.len(),
            head: self.head,
            index: 0,
            len: self.len,
            _marker: PhantomData,
        }
    }
}

impl<T> Default for ArenaDeque<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T> Drop for ArenaDeque<T> {
    fn drop(&mut self) {
        self.clear();
    }
}

impl<T: fmt::Debug> fmt::Debug for ArenaDeque<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list().entries(self.iter()).finish()
    }
}

impl<T> core::ops::Index<usize> for ArenaDeque<T> {
    type Output = T;
    fn index(&self, index: usize) -> &T {
        self.get(index).expect("ArenaDeque index out of bounds")
    }
}

impl<T> core::ops::IndexMut<usize> for ArenaDeque<T> {
    fn index_mut(&mut self, index: usize) -> &mut T {
        self.get_mut(index).expect("ArenaDeque index out of bounds")
    }
}

pub struct ArenaIterMut<'a, T> {
    ptr: *mut MaybeUninit<T>,
    cap: usize,
    head: usize,
    index: usize,
    len: usize,
    _marker: PhantomData<&'a mut T>,
}

impl<'a, T> Iterator for ArenaIterMut<'a, T> {
    type Item = &'a mut T;
    fn next(&mut self) -> Option<&'a mut T> {
        if self.index >= self.len {
            return None;
        }
        let slot = (self.head + self.index) % self.cap;
        self.index += 1;
        // SAFETY: each logical slot is yielded once, initialised,
        // and the borrow is tied to the `&mut ArenaDeque`.
        Some(unsafe { (*self.ptr.add(slot)).assume_init_mut() })
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        let rest = self.len - self.index;
        (rest, Some(rest))
    }
}

impl<T> fmt::Debug for ArenaIterMut<'_, T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ArenaIterMut")
            .field("remaining", &(self.len - self.index))
            .finish_non_exhaustive()
    }
}

pub struct ArenaDrain<'a, T> {
    deque: &'a mut ArenaDeque<T>,
}

impl<T> Iterator for ArenaDrain<'_, T> {
    type Item = T;
    fn next(&mut self) -> Option<T> {
        self.deque.pop_front()
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        (self.deque.len(), Some(self.deque.len()))
    }
}

impl<T> Drop for ArenaDrain<'_, T> {
    fn drop(&mut self) {
        self.deque.clear();
    }
}

impl<T> fmt::Debug for ArenaDrain<'_, T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ArenaDrain")
            .field("remaining", &self.deque.len())
            .finish_non_exhaustive()
    }
}

impl<T> Extend<T> for ArenaDeque<T> {
    fn extend<I: IntoIterator<Item = T>>(&mut self, iter: I) {
        for value in iter {
            self.push_back(value);
        }
    }
}

impl<T> FromIterator<T> for ArenaDeque<T> {
    fn from_iter<I: IntoIterator<Item = T>>(iter: I) -> Self {
        let mut out = Self::new();
        out.extend(iter);
        out
    }
}

impl<T, const N: usize> From<[T; N]> for ArenaDeque<T> {
    fn from(values: [T; N]) -> Self {
        values.into_iter().collect()
    }
}

pub struct ArenaIntoIter<T> {
    deque: ArenaDeque<T>,
}

impl<T> Iterator for ArenaIntoIter<T> {
    type Item = T;
    fn next(&mut self) -> Option<T> {
        self.deque.pop_front()
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        (self.deque.len(), Some(self.deque.len()))
    }
}

impl<T> DoubleEndedIterator for ArenaIntoIter<T> {
    fn next_back(&mut self) -> Option<T> {
        self.deque.pop_back()
    }
}

impl<T> fmt::Debug for ArenaIntoIter<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ArenaIntoIter")
            .field("remaining", &self.deque.len())
            .finish_non_exhaustive()
    }
}

impl<T> IntoIterator for ArenaDeque<T> {
    type Item = T;
    type IntoIter = ArenaIntoIter<T>;
    fn into_iter(self) -> ArenaIntoIter<T> {
        ArenaIntoIter { deque: self }
    }
}

pub struct ArenaIter<'a, T> {
    deque: &'a ArenaDeque<T>,
    index: usize,
    end: usize,
}

impl<'a, T> Iterator for ArenaIter<'a, T> {
    type Item = &'a T;
    fn next(&mut self) -> Option<&'a T> {
        if self.index >= self.end {
            return None;
        }
        let value = self.deque.get(self.index)?;
        self.index += 1;
        Some(value)
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        let rest = self.end - self.index;
        (rest, Some(rest))
    }
}

impl<'a, T> DoubleEndedIterator for ArenaIter<'a, T> {
    fn next_back(&mut self) -> Option<&'a T> {
        if self.index >= self.end {
            return None;
        }
        self.end -= 1;
        self.deque.get(self.end)
    }
}

impl<T> ExactSizeIterator for ArenaIter<'_, T> {}

impl<T> fmt::Debug for ArenaIter<'_, T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ArenaIter")
            .field("remaining", &(self.end - self.index))
            .finish_non_exhaustive()
    }
}

impl<'a, T> IntoIterator for &'a ArenaDeque<T> {
    type Item = &'a T;
    type IntoIter = ArenaIter<'a, T>;
    fn into_iter(self) -> ArenaIter<'a, T> {
        ArenaIter {
            deque: self,
            index: 0,
            end: self.len,
        }
    }
}

impl<'a, T> IntoIterator for &'a mut ArenaDeque<T> {
    type Item = &'a mut T;
    type IntoIter = ArenaIterMut<'a, T>;
    fn into_iter(self) -> ArenaIterMut<'a, T> {
        self.iter_mut()
    }
}

// ── sorted registry map ──────────────────────────────────────

/// Sorted-entry registry map over an arena buffer: the
/// `BTreeMap` replacement for scheduler registries. Lookup is
/// binary search; insert/remove shift the tail (cold writes).
pub struct ArenaMap<K, V> {
    entries: TcbVec<(K, V)>,
}

impl<K: Ord, V> ArenaMap<K, V> {
    pub const fn new() -> Self {
        Self {
            entries: TcbVec::new(),
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn is_arena_backed(&self) -> bool {
        self.entries.is_arena_backed()
    }

    fn search(&self, key: &K) -> Result<usize, usize> {
        self.entries
            .as_slice()
            .binary_search_by(|(k, _)| k.cmp(key))
    }

    pub fn get(&self, key: &K) -> Option<&V> {
        self.search(key)
            .ok()
            .map(|at| &self.entries.as_slice()[at].1)
    }

    pub fn get_mut(&mut self, key: &K) -> Option<&mut V> {
        let at = self.search(key).ok()?;
        Some(&mut self.entries.as_mut_slice()[at].1)
    }

    pub fn contains_key(&self, key: &K) -> bool {
        self.search(key).is_ok()
    }

    pub fn insert(&mut self, key: K, value: V) -> Option<V> {
        match self.search(&key) {
            Ok(at) => Some(core::mem::replace(
                &mut self.entries.as_mut_slice()[at].1,
                value,
            )),
            Err(at) => {
                self.entries.insert(at, (key, value));
                None
            }
        }
    }

    pub fn remove(&mut self, key: &K) -> Option<V> {
        let at = self.search(key).ok()?;
        Some(self.entries.remove(at).1)
    }

    /// `entry(key).or_insert_with(..)` without the entry API:
    /// returns the resident value, inserting `make()` first if
    /// absent. The closure runs only on a miss, like
    /// `or_insert_with`.
    pub fn get_or_insert_with(&mut self, key: K, make: impl FnOnce() -> V) -> &mut V {
        let at = match self.search(&key) {
            Ok(at) => at,
            Err(at) => {
                self.entries.insert(at, (key, make()));
                at
            }
        };
        &mut self.entries.as_mut_slice()[at].1
    }

    pub fn clear(&mut self) {
        self.entries.clear();
    }

    pub fn iter(&self) -> ArenaMapIter<'_, K, V> {
        ArenaMapIter {
            inner: self.entries.iter(),
        }
    }

    pub fn keys(&self) -> ArenaMapKeys<'_, K, V> {
        ArenaMapKeys {
            inner: self.entries.iter(),
        }
    }

    pub fn values(&self) -> ArenaMapValues<'_, K, V> {
        ArenaMapValues {
            inner: self.entries.iter(),
        }
    }
}

impl<K: Ord, V> Default for ArenaMap<K, V> {
    fn default() -> Self {
        Self::new()
    }
}

impl<K: fmt::Debug, V: fmt::Debug> fmt::Debug for ArenaMap<K, V> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_map()
            .entries(self.entries.iter().map(|(k, v)| (k, v)))
            .finish()
    }
}

/// Concrete iterators (not `impl Iterator`): an opaque
/// iterator's unknown drop glue extends the borrow across an
/// `if let … .position(…)` body that then mutates the
/// container (E0502); plain structs with no `Drop` end the
/// borrow at the scrutinee, like the std containers.
pub struct ArenaMapIter<'a, K, V> {
    inner: core::slice::Iter<'a, (K, V)>,
}
impl<'a, K, V> Iterator for ArenaMapIter<'a, K, V> {
    type Item = (&'a K, &'a V);
    fn next(&mut self) -> Option<(&'a K, &'a V)> {
        self.inner.next().map(|(k, v)| (k, v))
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        self.inner.size_hint()
    }
}
impl<'a, K, V> DoubleEndedIterator for ArenaMapIter<'a, K, V> {
    fn next_back(&mut self) -> Option<(&'a K, &'a V)> {
        self.inner.next_back().map(|(k, v)| (k, v))
    }
}
impl<K, V> ExactSizeIterator for ArenaMapIter<'_, K, V> {}
impl<K, V> fmt::Debug for ArenaMapIter<'_, K, V> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ArenaMapIter")
            .field("remaining", &self.inner.len())
            .finish_non_exhaustive()
    }
}

pub struct ArenaMapKeys<'a, K, V> {
    inner: core::slice::Iter<'a, (K, V)>,
}
impl<'a, K, V> Iterator for ArenaMapKeys<'a, K, V> {
    type Item = &'a K;
    fn next(&mut self) -> Option<&'a K> {
        self.inner.next().map(|(k, _)| k)
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        self.inner.size_hint()
    }
}
impl<'a, K, V> DoubleEndedIterator for ArenaMapKeys<'a, K, V> {
    fn next_back(&mut self) -> Option<&'a K> {
        self.inner.next_back().map(|(k, _)| k)
    }
}
impl<K, V> ExactSizeIterator for ArenaMapKeys<'_, K, V> {}
impl<K, V> fmt::Debug for ArenaMapKeys<'_, K, V> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ArenaMapKeys")
            .field("remaining", &self.inner.len())
            .finish_non_exhaustive()
    }
}

pub struct ArenaMapValues<'a, K, V> {
    inner: core::slice::Iter<'a, (K, V)>,
}
impl<'a, K, V> Iterator for ArenaMapValues<'a, K, V> {
    type Item = &'a V;
    fn next(&mut self) -> Option<&'a V> {
        self.inner.next().map(|(_, v)| v)
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        self.inner.size_hint()
    }
}
impl<'a, K, V> DoubleEndedIterator for ArenaMapValues<'a, K, V> {
    fn next_back(&mut self) -> Option<&'a V> {
        self.inner.next_back().map(|(_, v)| v)
    }
}
impl<K, V> ExactSizeIterator for ArenaMapValues<'_, K, V> {}
impl<K, V> fmt::Debug for ArenaMapValues<'_, K, V> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ArenaMapValues")
            .field("remaining", &self.inner.len())
            .finish_non_exhaustive()
    }
}
