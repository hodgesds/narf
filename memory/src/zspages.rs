// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Related Linux source (v7.4): mm/zsmalloc.c (`zs_malloc`, `zs_free`, `zs_create_pool`,
// `calculate_zspage_chain_size`, `get_fullness_group`, `__zs_compact`, `migrate_zspage`,
// `zs_can_compact`, `zs_huge_class_size`, `NR_ZSPAGES`).

//! The pages of memory that compressed pages are in (`nr_zspages`).
//!
//! An object is of one of the sizes 32, 48, ... 4096. For each size there are zspages: one
//! to eight pages that need not be neighbours, as many as leave the least unused behind the
//! last object that fits. So an object can begin in one page and end in the next. Sizes
//! whose zspages have as many pages and as many objects are one class. Above
//! [`HUGE_SIZE`] an object has a page of its own.
//!
//! Every object begins with a word that says whose it is: the address of its [`Handle`],
//! which has where the object lies. That lets [`compact`](ZsPages::compact) move an object
//! while its owner keeps the [`Place`]. A zspage goes back to the allocator with the last
//! object in it. Whoever reads or writes an object has it [pinned](Pinned), and a zspage
//! with a pinned object stays as it is.
//!
//! The owner of a [`ZsPages`] locks it, knows how long is what it put in a place, and gives
//! back every place before it drops the pages. What is allocated is allocated before the
//! lock is taken, and what a call gives back is dropped after it.

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::cell::Cell;
use core::ptr::NonNull;
use core::sync::atomic::{AtomicU32, Ordering};

use narf_lib::sync::with_shared_alloc;
use narf_lib::tcb_arena::TcbVec;

use crate::frame::PhysFrame;
use crate::vmstat::{mod_node_of, NodeItem};
use crate::zpool::ZPAGE_SIZE;
use crate::PhysAddr;

/// `ZS_MIN_ALLOC_SIZE`.
const MIN_SIZE: usize = 32;
/// `ZS_SIZE_CLASS_DELTA`.
const DELTA: usize = ZPAGE_SIZE >> 8;
/// `ZS_SIZE_CLASSES`.
const SIZES: usize = (ZPAGE_SIZE - MIN_SIZE).div_ceil(DELTA) + 1;
/// `CONFIG_ZSMALLOC_CHAIN_SIZE`: the most pages in a zspage.
const CHAIN_MAX: usize = 8;
/// `ZS_HANDLE_SIZE`: the word at the start of an object.
const HEAD: usize = core::mem::size_of::<u64>();
/// `OBJ_ALLOCATED_TAG`, in that word. Without it the rest is the next free object.
const ALLOCATED: u64 = 1;
/// There is no free object.
const NONE: u16 = u16::MAX;
/// `ZS_INUSE_RATIO_10` to `ZS_INUSE_RATIO_99`: zspages with a free object, by how much of
/// them is in use.
const GROUPS: usize = 10;

/// What the zspages of one class are like.
#[derive(Clone, Copy, Debug)]
struct Shape {
    /// Bytes of an object.
    size: u16,
    pages: u8,
    objects: u16,
}

impl Shape {
    const EMPTY: Self = Self {
        size: 0,
        pages: 0,
        objects: 0,
    };

    /// For the size with number `index`, with `calculate_zspage_chain_size`.
    const fn of(index: usize) -> Self {
        let size = MIN_SIZE + index * DELTA;
        let size = if size > ZPAGE_SIZE { ZPAGE_SIZE } else { size };
        let mut pages = 1;
        if !size.is_power_of_two() {
            let mut waste = usize::MAX;
            let mut count = 1;
            while count <= CHAIN_MAX {
                if count * ZPAGE_SIZE % size < waste {
                    waste = count * ZPAGE_SIZE % size;
                    pages = count;
                }
                count += 1;
            }
        }
        Self {
            size: size as u16,
            pages: pages as u8,
            objects: (pages * ZPAGE_SIZE / size) as u16,
        }
    }

    /// `can_merge`.
    const fn is_like(&self, other: &Self) -> bool {
        self.pages == other.pages && self.objects == other.objects
    }

    /// `ZsHugePage`: the object has the page for itself, and does not begin with its owner.
    const fn is_huge(&self) -> bool {
        self.objects == 1
    }
}

/// The classes, the one of the largest objects first, how many there are, and the class of
/// each size.
const TABLE: ([Shape; SIZES], usize, [u8; SIZES]) = {
    let mut shapes = [Shape::EMPTY; SIZES];
    let mut classes = [0u8; SIZES];
    let mut count = 0;
    let mut index = SIZES;
    while index > 0 {
        index -= 1;
        let shape = Shape::of(index);
        if count == 0 || !shape.is_like(&shapes[count - 1]) {
            shapes[count] = shape;
            count += 1;
        }
        classes[index] = (count - 1) as u8;
    }
    (shapes, count, classes)
};
static SHAPES: [Shape; SIZES] = TABLE.0;
const CLASSES: usize = TABLE.1;
static CLASS_OF: [u8; SIZES] = TABLE.2;

/// `zs_huge_class_size`: as many bytes and more have a page of their own.
pub(crate) const HUGE_SIZE: usize = {
    let mut class = 0;
    while TABLE.0[class].is_huge() {
        class += 1;
    }
    TABLE.0[class].size as usize - (HEAD - 1)
};

/// `lookup_size_class`: the class of an object with `len` bytes of data.
fn class_for(len: usize) -> usize {
    let size = (len + HEAD).max(MIN_SIZE);
    let index = (size - MIN_SIZE).div_ceil(DELTA).min(SIZES - 1);
    usize::from(CLASS_OF[index])
}

type Link = Option<NonNull<Zspage>>;

/// `struct zspage`. What is in a cell is looked at only under the lock of the pool, or
/// while the zspage is in none.
#[derive(Debug)]
struct Zspage {
    pages: [PhysAddr; CHAIN_MAX],
    class: u8,
    /// How many have an object of it pinned. It grows only under the lock of the pool.
    readers: AtomicU32,
    inuse: Cell<u16>,
    /// The first free object.
    free: Cell<u16>,
    /// Its neighbours in the list of its group.
    prev: Cell<Link>,
    next: Cell<Link>,
}

impl Zspage {
    fn shape(&self) -> &'static Shape {
        &SHAPES[usize::from(self.class)]
    }

    /// The byte at `offset`, and how many there are from it to the end of its page.
    fn at(&self, offset: usize) -> (*mut u8, usize) {
        let page = self.pages[offset / ZPAGE_SIZE].kernel_mut_ptr::<u8>();
        let inside = offset % ZPAGE_SIZE;
        (page.wrapping_add(inside), ZPAGE_SIZE - inside)
    }

    /// The word at the start of `object`. Sizes are multiples of 16, so it is in one page.
    fn head(&self, object: u16) -> *mut u64 {
        let offset = usize::from(object) * usize::from(self.shape().size);
        self.at(offset).0.cast()
    }

    /// `get_fullness_group`, counted from 0; `None` if it is full or empty.
    fn group(&self) -> Option<usize> {
        let inuse = usize::from(self.inuse.get());
        let objects = usize::from(self.shape().objects);
        (inuse != 0 && inuse != objects).then(|| (100 * inuse / objects / 10).min(GROUPS - 1))
    }

    /// `obj_malloc`: a free object, for the owner at `handle`.
    ///
    /// # Safety
    /// There is a free one, and nobody else looks at the free ones meanwhile.
    unsafe fn allocate(&self, handle: *const Handle) -> u16 {
        let object = self.free.get();
        self.inuse.set(self.inuse.get() + 1);
        if self.shape().is_huge() {
            self.free.set(NONE);
        } else {
            let head = self.head(object);
            // SAFETY: by the caller; the word of a free object is the pool's.
            unsafe {
                self.free.set((head.read() >> 1) as u16);
                head.write(handle as u64 | ALLOCATED);
            }
        }
        object
    }

    /// `obj_free`.
    ///
    /// # Safety
    /// `object` is allocated and nobody uses it any more, and nobody else looks at the free
    /// ones meanwhile.
    unsafe fn release(&self, object: u16) {
        self.inuse.set(self.inuse.get() - 1);
        if !self.shape().is_huge() {
            // SAFETY: by the caller.
            unsafe { self.head(object).write(u64::from(self.free.get()) << 1) };
        }
        self.free.set(object);
    }
}

/// A zspage that is in no pool: a new one, or one without an object. Dropping it frees it.
#[derive(Debug)]
pub(crate) struct Loose(Box<Zspage>);

impl Loose {
    /// One without pages.
    fn empty() -> Option<Self> {
        let zspage = with_shared_alloc(|| {
            Box::try_new(Zspage {
                pages: [PhysAddr::new(0); CHAIN_MAX],
                class: 0,
                readers: AtomicU32::new(0),
                inuse: Cell::new(0),
                free: Cell::new(0),
                prev: Cell::new(None),
                next: Cell::new(None),
            })
        });
        zspage.ok().map(Self)
    }

    /// `alloc_zspage`: for objects with `len` bytes of data. Call it with no lock held, so
    /// that the allocator may make room.
    pub(crate) fn new(len: usize) -> Option<Self> {
        Self::empty()?.with_pages(len)
    }

    /// An empty one with the pages for objects with `len` bytes of data.
    fn with_pages(self, len: usize) -> Option<Self> {
        let mut loose = self;
        loose.0.class = class_for(len) as u8;
        let shape = loose.0.shape();
        for page in &mut loose.0.pages[..usize::from(shape.pages)] {
            // What there is by then goes with `loose` if one is refused.
            *page = crate::alloc_frame().ok()?.start_address();
            mod_node_of(*page, NodeItem::ZsPages, 1);
        }
        if !shape.is_huge() {
            for object in 0..shape.objects {
                let next = if object + 1 == shape.objects {
                    NONE
                } else {
                    object + 1
                };
                // SAFETY: new pages, which nobody else has.
                unsafe { loose.0.head(object).write(u64::from(next) << 1) };
            }
        }
        Some(loose)
    }

    fn into_inner(self) -> Box<Zspage> {
        let this = core::mem::ManuallyDrop::new(self);
        // SAFETY: `this` is neither used nor dropped after that.
        unsafe { core::ptr::read(&this.0) }
    }
}

impl Drop for Loose {
    fn drop(&mut self) {
        for page in self.0.pages.iter().filter(|page| page.raw() != 0) {
            mod_node_of(*page, NodeItem::ZsPages, -1);
            crate::frame::free_frame(PhysFrame::new(*page));
        }
    }
}

/// Where an object lies now. It is looked at only under the lock of the pool.
#[derive(Debug)]
pub(crate) struct Handle {
    zspage: Cell<Link>,
    object: Cell<u16>,
}

impl Handle {
    /// `cache_alloc_handle`. Call it with no lock held.
    pub(crate) fn new() -> Option<Box<Self>> {
        with_shared_alloc(|| {
            Box::try_new(Self {
                zspage: Cell::new(None),
                object: Cell::new(0),
            })
        })
        .ok()
    }

    fn zspage(&self) -> NonNull<Zspage> {
        (self.zspage.get()).expect("a place that was taken is in a zspage")
    }
}

/// What the objects of a pool need beside pages, for an owner that puts them there with a
/// spinlock held: the heap has little for who does that.
#[derive(Debug)]
pub(crate) struct Spare(Vec<(Box<Handle>, Loose)>);

impl Spare {
    /// For `count` objects. Call it with no lock held, and drop it so.
    pub(crate) fn new(count: usize) -> Option<Self> {
        let mut spare = Vec::new();
        spare.try_reserve_exact(count).ok()?;
        for _ in 0..count {
            spare.push((Handle::new()?, Loose::empty()?));
        }
        Some(Self(spare))
    }
}

/// An object, for its owner: the address of its [`Handle`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Place(NonNull<Handle>);

// SAFETY: a name. Only the pool that it is of looks behind it, under its lock.
unsafe impl Send for Place {}
// SAFETY: as above.
unsafe impl Sync for Place {}

/// An object that stays where it is until this is dropped (`zspage_read_lock`).
#[derive(Debug)]
pub(crate) struct Pinned {
    zspage: NonNull<Zspage>,
    object: u16,
}

impl Pinned {
    /// `len` bytes of data of the object, in the one or two pages that have them.
    fn parts(&self, len: usize) -> [(*mut u8, usize); 2] {
        // SAFETY: a zspage with a reader is not freed, and `pages` and `class` never
        // change.
        let zspage = unsafe { self.zspage.as_ref() };
        let shape = zspage.shape();
        let head = if shape.is_huge() { 0 } else { HEAD };
        let start = usize::from(self.object) * usize::from(shape.size) + head;
        let (first, room) = zspage.at(start);
        if len <= room {
            return [(first, len), (first, 0)];
        }
        [(first, room), (zspage.at(start + room).0, len - room)]
    }

    /// Where the first byte is, to know the node it lies on.
    pub(crate) fn start(&self) -> *const u8 {
        self.parts(0)[0].0.cast_const()
    }

    /// `zs_obj_write`: copy `from` there.
    ///
    /// # Safety
    /// The place was taken for as many bytes, and nobody reads or writes it meanwhile.
    pub(crate) unsafe fn fill(&self, from: &[u8]) {
        let mut left = from;
        for (to, len) in self.parts(from.len()) {
            let (part, rest) = left.split_at(len);
            // SAFETY: by the caller; `len` bytes of the object are there.
            unsafe { core::ptr::copy_nonoverlapping(part.as_ptr(), to, len) };
            left = rest;
        }
    }

    /// The `len` bytes that are there, the second part empty if one page has them all.
    ///
    /// # Safety
    /// They were written with [`Self::fill`], and nobody writes the place or gives it back
    /// while this lives.
    pub(crate) unsafe fn bytes(&self, len: usize) -> [&[u8]; 2] {
        self.parts(len).map(|(from, len)| {
            // SAFETY: by the caller; `len` bytes of the object are there.
            unsafe { core::slice::from_raw_parts(from, len) }
        })
    }
}

impl Drop for Pinned {
    fn drop(&mut self) {
        // SAFETY: a zspage with a reader is not freed. This is the last use.
        let zspage = unsafe { self.zspage.as_ref() };
        zspage.readers.fetch_sub(1, Ordering::Release);
    }
}

/// `struct size_class`.
#[derive(Debug)]
struct Class {
    /// The first zspage of each group.
    groups: [Link; GROUPS],
    zspages: u64,
    /// Objects in use.
    inuse: u64,
}

/// What is left of an object that was given back. The caller drops it with no lock held.
#[must_use]
#[derive(Debug)]
pub(crate) struct Leftover {
    _handle: Box<Handle>,
    _zspage: Option<Loose>,
}

/// What [`ZsPages::compact`] did.
#[must_use]
#[derive(Debug)]
enum Step {
    /// There is nothing to gain in the class, or what there is is in use just now.
    Done,
    /// Objects were moved into a zspage that is full now.
    Moved,
    /// The last object of this one was moved.
    Freed(Loose),
}

/// The pages of one pool.
#[derive(Debug)]
pub(crate) struct ZsPages {
    /// Empty until [`Self::prepare`].
    classes: TcbVec<Class>,
    pages: u64,
}

// SAFETY: the links are between zspages that only this has, and are followed only through
// it.
unsafe impl Send for ZsPages {}
// SAFETY: all that a shared reference allows is to read and to count a reader.
unsafe impl Sync for ZsPages {}

impl ZsPages {
    pub(crate) const fn new() -> Self {
        Self {
            classes: TcbVec::new(),
            pages: 0,
        }
    }

    /// Have what [`Self::take_in`] needs. `false`: there is no memory for that.
    pub(crate) fn prepare(&mut self) -> bool {
        if self.classes.is_empty() {
            if self.classes.try_reserve_exact(CLASSES).is_err() {
                return false;
            }
            self.classes.resize_with(CLASSES, || Class {
                groups: [None; GROUPS],
                zspages: 0,
                inuse: 0,
            });
        }
        true
    }

    /// How many pages there are (`zs_get_total_pages`).
    pub(crate) fn pages(&self) -> u64 {
        self.pages
    }

    /// `insert_zspage`: first of its group, and in none if it is full.
    ///
    /// # Safety
    /// It is a zspage of this pool that is in no list.
    unsafe fn insert(&mut self, zspage: NonNull<Zspage>) {
        // SAFETY: by the caller.
        let this = unsafe { zspage.as_ref() };
        let Some(group) = this.group() else {
            return;
        };
        let first = &mut self.classes[usize::from(this.class)].groups[group];
        let next = first.replace(zspage);
        this.prev.set(None);
        this.next.set(next);
        if let Some(next) = next {
            // SAFETY: another zspage of this pool.
            unsafe { next.as_ref() }.prev.set(Some(zspage));
        }
    }

    /// `remove_zspage`: out of the list of its group. What says which that is did not
    /// change since [`Self::insert`].
    ///
    /// # Safety
    /// It is a zspage of this pool.
    unsafe fn remove(&mut self, zspage: NonNull<Zspage>) {
        // SAFETY: by the caller.
        let this = unsafe { zspage.as_ref() };
        let Some(group) = this.group() else {
            return;
        };
        let (prev, next) = (this.prev.take(), this.next.take());
        if let Some(next) = next {
            // SAFETY: another zspage of this pool.
            unsafe { next.as_ref() }.prev.set(prev);
        }
        match prev {
            Some(prev) => {
                // SAFETY: as above.
                let prev = unsafe { prev.as_ref() };
                prev.next.set(next);
            }
            None => self.classes[usize::from(this.class)].groups[group] = next,
        }
    }

    /// Put an object for `handle` in `zspage`.
    ///
    /// # Safety
    /// It is a zspage of this pool, is in no list and has a free object.
    unsafe fn place_in(&mut self, zspage: NonNull<Zspage>, handle: Box<Handle>) -> (Place, Pinned) {
        // `give` takes the box back.
        let handle = NonNull::from(Box::leak(handle));
        // SAFETY: by the caller; `&mut self` has the free objects to itself.
        let object = unsafe {
            let this = zspage.as_ref();
            this.readers.fetch_add(1, Ordering::Relaxed);
            let object = this.allocate(handle.as_ptr());
            handle.as_ref().zspage.set(Some(zspage));
            handle.as_ref().object.set(object);
            self.classes[usize::from(this.class)].inuse += 1;
            self.insert(zspage);
            object
        };
        (Place(handle), Pinned { zspage, object })
    }

    /// A place for `len` bytes, at least one and at most a page, in a zspage that is there,
    /// the fullest one. If there is none, the caller brings one for [`Self::take_in`], with
    /// the handle that it gets back.
    pub(crate) fn take(
        &mut self,
        len: usize,
        handle: Box<Handle>,
    ) -> Result<(Place, Pinned), Box<Handle>> {
        let found = (self.classes.get(class_for(len)))
            .and_then(|class| class.groups.iter().rev().find_map(|first| *first));
        let Some(zspage) = found else {
            return Err(handle);
        };
        // SAFETY: a zspage of this pool, from the list of its group, so it has a free
        // object.
        unsafe {
            self.remove(zspage);
            Ok(self.place_in(zspage, handle))
        }
    }

    /// The first place in `zspage`, which is one of this pool now. [`Self::prepare`] was
    /// called before.
    pub(crate) fn take_in(&mut self, zspage: Loose, handle: Box<Handle>) -> (Place, Pinned) {
        self.pages += u64::from(zspage.0.shape().pages);
        self.classes[usize::from(zspage.0.class)].zspages += 1;
        let zspage = NonNull::from(Box::leak(zspage.into_inner()));
        // SAFETY: a zspage of this pool, new and in no list.
        unsafe { self.place_in(zspage, handle) }
    }

    /// A place for `len` bytes, in new pages if need be, with what it needs beside them
    /// from `spare`.
    pub(crate) fn place_for(&mut self, len: usize, spare: &mut Spare) -> Option<(Place, Pinned)> {
        if !self.prepare() {
            return None;
        }
        let (handle, zspage) = spare.0.pop()?;
        match self.take(len, handle) {
            Ok(taken) => Some(taken),
            Err(handle) => Some(self.take_in(zspage.with_pages(len)?, handle)),
        }
    }

    /// Have the object at `place` stay where it is (`zs_obj_read_begin`).
    pub(crate) fn pin(&self, place: Place) -> Pinned {
        // SAFETY: a place of this pool that was not given back, so its handle and its
        // zspage are there.
        unsafe {
            let handle = place.0.as_ref();
            let zspage = handle.zspage();
            zspage.as_ref().readers.fetch_add(1, Ordering::Relaxed);
            Pinned {
                zspage,
                object: handle.object.get(),
            }
        }
    }

    /// `zs_free`: give back `place`, which nobody uses any more.
    pub(crate) fn give(&mut self, place: Place) -> Leftover {
        // SAFETY: `place_in` made the place from a box, and this is the last use of it.
        let handle = unsafe { Box::from_raw(place.0.as_ptr()) };
        let zspage = handle.zspage();
        // SAFETY: a zspage of this pool, which has the object.
        let emptied = unsafe {
            self.remove(zspage);
            let this = zspage.as_ref();
            this.release(handle.object.get());
            self.classes[usize::from(this.class)].inuse -= 1;
            self.put_back(zspage)
        };
        Leftover {
            _handle: handle,
            _zspage: emptied,
        }
    }

    /// `putback_zspage`: `zspage` into its list, or out of the pool if it is empty.
    ///
    /// # Safety
    /// It is a zspage of this pool that is in no list.
    unsafe fn put_back(&mut self, zspage: NonNull<Zspage>) -> Option<Loose> {
        // SAFETY: by the caller.
        if unsafe { zspage.as_ref() }.inuse.get() != 0 {
            // SAFETY: by the caller.
            unsafe { self.insert(zspage) };
            return None;
        }
        // SAFETY: `take_in` made the pointer from a box, and nobody looks for an object in
        // an empty zspage.
        let zspage = Loose(unsafe { Box::from_raw(zspage.as_ptr()) });
        self.pages -= u64::from(zspage.0.shape().pages);
        self.classes[usize::from(zspage.0.class)].zspages -= 1;
        Some(zspage)
    }

    /// `zs_can_compact`: the pages that moving objects of `class` could free.
    fn can_compact(&self, class: usize) -> u64 {
        let shape = &SHAPES[class];
        self.classes.get(class).map_or(0, |class| {
            let objects = u64::from(shape.objects);
            let unused = (class.zspages * objects).saturating_sub(class.inuse);
            unused / objects * u64::from(shape.pages)
        })
    }

    /// The pages that [`Self::compact`] could free (`zs_shrinker_count`).
    pub(crate) fn compactable(&self) -> u64 {
        (0..CLASSES).map(|class| self.can_compact(class)).sum()
    }

    /// One round of `__zs_compact` for `class`: move objects of the emptiest zspage into the
    /// fullest one that has room, until one is empty or the other is full. So the lock is
    /// held for no more than the objects of one zspage.
    fn compact(&mut self, class: usize) -> Step {
        if self.can_compact(class) == 0 {
            return Step::Done;
        }
        let fullest = |class: &Class| class.groups.iter().rev().find_map(|first| *first);
        let emptiest = |class: &Class| class.groups.iter().find_map(|first| *first);
        let Some(to) = fullest(&self.classes[class]) else {
            return Step::Done;
        };
        // SAFETY: zspages of this pool, each out of the list of its group before that
        // changes. Nobody has an object of `from` pinned, nor can pin one, since that needs
        // the lock.
        unsafe {
            self.remove(to);
            let from = emptiest(&self.classes[class])
                .filter(|from| from.as_ref().readers.load(Ordering::Acquire) == 0);
            let Some(from) = from else {
                self.insert(to);
                return Step::Done;
            };
            self.remove(from);
            migrate(from, to);
            self.insert(to);
            match self.put_back(from) {
                Some(empty) => Step::Freed(empty),
                None => Step::Moved,
            }
        }
    }
}

/// `zs_compact`: move objects together, class by class, until at most `most` pages are free.
/// Returns how many are. `with` runs its argument with the pool locked, each time anew.
pub(crate) fn compact(mut with: impl FnMut(&mut dyn FnMut(&mut ZsPages)), most: u64) -> u64 {
    let mut freed = 0;
    for (class, shape) in SHAPES[..CLASSES].iter().enumerate() {
        let pages = u64::from(shape.pages);
        while freed + pages <= most {
            let mut step = Step::Done;
            with(&mut |pool| step = pool.compact(class));
            match step {
                Step::Done => break,
                Step::Moved => {}
                Step::Freed(zspage) => {
                    freed += pages;
                    drop(zspage);
                }
            }
        }
    }
    freed
}

/// `migrate_zspage`: move objects from `from` to `to` until that is full or `from` empty.
///
/// # Safety
/// Two zspages of one class of a pool, whose lock is held. Nobody has an object of `from`
/// pinned.
unsafe fn migrate(from: NonNull<Zspage>, to: NonNull<Zspage>) {
    // SAFETY: by the caller.
    let (from, into) = unsafe { (from.as_ref(), to.as_ref()) };
    let shape = from.shape();
    for object in 0..shape.objects {
        if into.inuse.get() == shape.objects || from.inuse.get() == 0 {
            return;
        }
        // SAFETY: the first word of an object is the pool's, whose lock is held.
        let word = unsafe { from.head(object).read() };
        let handle = (word & !ALLOCATED) as *const Handle;
        if word & ALLOCATED == 0 || handle.is_null() {
            continue;
        }
        // SAFETY: `into` has a free object, and `object` is allocated and nobody uses it.
        // Its first word is the address of its handle, which lives as long as it does.
        unsafe {
            let new = into.allocate(handle);
            copy_object((from, object), (into, new));
            (*handle).zspage.set(Some(to));
            (*handle).object.set(new);
            from.release(object);
        }
    }
}

/// `zs_object_copy`: what is behind the first word of an object.
///
/// # Safety
/// Two objects of one class; nobody uses `to`, and nobody writes `from`.
unsafe fn copy_object(from: (&Zspage, u16), to: (&Zspage, u16)) {
    let size = usize::from(from.0.shape().size);
    let mut done = HEAD;
    while done < size {
        let (source, left) = from.0.at(usize::from(from.1) * size + done);
        let (target, room) = to.0.at(usize::from(to.1) * size + done);
        let len = left.min(room).min(size - done);
        // SAFETY: by the caller; `len` bytes of either are in one page.
        unsafe { core::ptr::copy_nonoverlapping(source, target, len) };
        done += len;
    }
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// Where an object is, how long it is, and the byte that it is full of.
    type Object = (Place, usize, u8);

    fn store(pool: &mut ZsPages, len: usize, byte: u8) -> Option<Object> {
        let (place, pinned) = pool.place_for(len, &mut Spare::new(1)?)?;
        // SAFETY: the place was just taken for as many bytes.
        unsafe { pinned.fill(&alloc::vec![byte; len]) };
        Some((place, len, byte))
    }

    fn is_whole(pool: &ZsPages, &(place, len, byte): &Object) -> bool {
        let pinned = pool.pin(place);
        // SAFETY: `store` filled it, and it was not given back.
        let [first, second] = unsafe { pinned.bytes(len) };
        first.len() + second.len() == len && first.iter().chain(second).all(|at| *at == byte)
    }

    /// The classes are those of zsmalloc with up to eight pages in a zspage, and so is the
    /// length from which on an object has a page of its own.
    fn smoke_zspages_classes() -> TestResult {
        // Data of so many bytes, and the size, pages and objects of its class.
        let known = [
            (1, (32, 1, 128)),
            (25, (48, 3, 256)),
            (232, (240, 1, 17)),
            (700, (720, 3, 17)),
            (2040, (2048, 1, 2)),
            (2041, (2176, 8, 15)),
            (3000, (3072, 3, 4)),
            (HUGE_SIZE - 1, (3632, 8, 9)),
            (HUGE_SIZE, (4096, 1, 1)),
            (ZPAGE_SIZE, (4096, 1, 1)),
        ];
        for (len, wanted) in known {
            let shape = &SHAPES[class_for(len)];
            if (shape.size, shape.pages, shape.objects) != wanted {
                return TestResult::Fail("a length is in another class");
            }
        }
        if CLASSES != 119 || HUGE_SIZE != 3625 {
            return TestResult::Fail("there are more or fewer classes");
        }
        TestResult::Pass
    }
    kernel_test_in!("memory/zspages", smoke_zspages_classes);

    /// Objects of every length lie one beside the other, also over the end of a page, a
    /// zspage is used again before there is a new one, and all go back.
    fn smoke_zspages_share_pages() -> TestResult {
        let mut pool = ZsPages::new();
        let mut taken: Vec<Object> = Vec::new();
        let mut failed = None;
        for len in [1, 60, 700, 2041, 3000, HUGE_SIZE, ZPAGE_SIZE] {
            let before = pool.pages();
            let shape = &SHAPES[class_for(len)];
            // One more than are in a zspage.
            for nth in 0..=shape.objects {
                match store(&mut pool, len, (usize::from(nth) + len) as u8) {
                    Some(object) => taken.push(object),
                    None => failed = Some("no memory"),
                }
            }
            if failed.is_none() && pool.pages() != before + 2 * u64::from(shape.pages) {
                failed = Some("one more than fit in a zspage does not take two");
            }
        }
        if !taken.iter().all(|object| is_whole(&pool, object)) {
            failed = failed.or(Some("two objects have bytes in common"));
        }
        // Every other one first, so that full zspages have room again.
        let pages = pool.pages();
        let mut rest = Vec::new();
        for (nth, object) in taken.into_iter().enumerate() {
            if nth % 2 == 0 {
                drop(pool.give(object.0));
            } else {
                rest.push(object);
            }
        }
        if !rest.iter().all(|object| is_whole(&pool, object)) {
            failed = failed.or(Some("giving an object back changed another"));
        }
        if failed.is_none() {
            let before = pool.pages();
            match store(&mut pool, 60, 1) {
                Some(object) => rest.push(object),
                None => failed = Some("no memory"),
            }
            if pool.pages() != before {
                failed = Some("a zspage with room is not used again");
            }
        }
        if pool.pages() >= pages {
            failed = failed.or(Some("a page of its own did not go back"));
        }
        for object in rest {
            drop(pool.give(object.0));
        }
        if pool.pages() != 0
            || pool
                .classes
                .iter()
                .any(|class| class.groups != [None; GROUPS])
        {
            failed = failed.or(Some("an empty pool has pages"));
        }
        failed.map_or(TestResult::Pass, TestResult::Fail)
    }
    kernel_test_in!("memory/zspages", smoke_zspages_share_pages);

    /// Compaction moves what is left in emptied zspages together and frees the pages,
    /// while every place has its bytes still; an object that is being read stays.
    fn smoke_zspages_compact() -> TestResult {
        /// Three pages with four objects, two of which go over the end of a page.
        const LEN: usize = 3000;
        const ZSPAGES: usize = 3;

        let mut pool = ZsPages::new();
        let mut objects = Vec::new();
        for nth in 0..ZSPAGES * 4 {
            match store(&mut pool, LEN, nth as u8 + 1) {
                Some(object) => objects.push(object),
                None => break,
            }
        }
        if objects.len() != ZSPAGES * 4 {
            for object in objects {
                drop(pool.give(object.0));
            }
            return TestResult::Skip("no memory for the test");
        }
        let mut failed = None;
        let all = |pool: &mut ZsPages| compact(|f| f(pool), u64::MAX);
        if pool.compactable() != 0 || all(&mut pool) != 0 {
            failed = Some("full zspages are compacted");
        }
        // Another one is left in each.
        let mut left = Vec::new();
        for (nth, object) in objects.into_iter().enumerate() {
            if nth % 4 == nth / 4 {
                left.push(object);
            } else {
                drop(pool.give(object.0));
            }
        }
        if pool.compactable() != 6 {
            failed = failed.or(Some("two of three zspages could go, and that is not told"));
        }
        let read: Vec<Pinned> = left.iter().map(|object| pool.pin(object.0)).collect();
        if all(&mut pool) != 0 {
            failed = failed.or(Some("an object moved while it was read"));
        }
        drop(read);
        if compact(|f| f(&mut pool), 2) != 0 {
            failed = failed.or(Some("more pages were freed than were wanted"));
        }
        if all(&mut pool) != 6 || pool.pages() != 3 || pool.compactable() != 0 {
            failed = failed.or(Some("compaction did not free what it could"));
        }
        if !left.iter().all(|object| is_whole(&pool, object)) {
            failed = failed.or(Some("an object is not the same after it moved"));
        }
        // The free objects are found again, and those that moved can go.
        match store(&mut pool, LEN, 99) {
            Some(object) => left.push(object),
            None => failed = failed.or(Some("no memory")),
        }
        if pool.pages() != 3 || !left.iter().all(|object| is_whole(&pool, object)) {
            failed = failed.or(Some("the zspage that was filled has no room left"));
        }
        for object in left {
            drop(pool.give(object.0));
        }
        if pool.pages() != 0 {
            failed = failed.or(Some("an empty pool has pages"));
        }
        failed.map_or(TestResult::Pass, TestResult::Fail)
    }
    kernel_test_in!("memory/zspages", smoke_zspages_compact);
}
