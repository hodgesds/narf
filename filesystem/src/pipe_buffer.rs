// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Page-buffer ring. Payload ranges become immutable when published; only
//! the owning, mergeable tail may append beyond its published end.
const PIPE_BUF: usize = 4096;
const PIPE_DEFAULT_BYTES: usize = 65536;
use alloc::sync::Arc;
use narf_lib::tcb_arena::TcbVec;

/// A file's retained page fragment, ready for zero-copy pipe publication.
#[derive(Debug)]
pub struct SplicePage {
    pin: narf_memory::address_space::UserPagePin,
    offset: usize,
    len: usize,
}

impl SplicePage {
    pub fn byte_len(&self) -> usize {
        self.len
    }

    pub fn new(pin: narf_memory::address_space::UserPagePin, offset: usize, len: usize) -> Self {
        assert!(offset < PIPE_BUF && len != 0 && len <= PIPE_BUF - offset);
        Self { pin, offset, len }
    }
}

#[derive(Debug)]
struct OwnedPage {
    frame: narf_memory::PhysFrame,
}

impl OwnedPage {
    fn allocate() -> Result<Self, ()> {
        let page = Self::allocate_uninit()?;
        // SAFETY: exclusive fresh allocator page. Actors receive initialized
        // mutable slices, including on short reads and copy failures.
        unsafe {
            core::ptr::write_bytes(page.pointer(), 0, PIPE_BUF);
        }
        Ok(page)
    }

    fn allocate_uninit() -> Result<Self, ()> {
        // Under the pipe's lock, which sleeps, as `alloc_page` waits under
        // `pipe->mutex`.
        let frame = narf_memory::reclaim::alloc_waiting(narf_memory::frame::alloc_frame_above_min)
            .map_err(|_| ())?;
        let page = Self { frame };
        // `__GFP_ACCOUNT`.
        narf_memory::kmem::charge_frame(frame, narf_memory::kmem::KernelItem::Other)
            .then_some(page)
            .ok_or(())
    }

    fn pointer(&self) -> *mut u8 {
        self.frame.start_address().kernel_mut_ptr()
    }
}

impl Drop for OwnedPage {
    fn drop(&mut self) {
        narf_memory::free_frame(self.frame);
    }
}

// SAFETY: published ranges are immutable. Only a mergeable buffer owns the
// right to append after its end, serialized by its pipe queue lock. Duplicate
// references never inherit that right; a split move leaves it with the source.
// No whole-page mutable reference is formed after the page is shared.
unsafe impl Sync for OwnedPage {}

#[derive(Debug)]
enum Page {
    Owned(OwnedPage),
    Shared(Arc<OwnedPage>),
    Pinned(Arc<narf_memory::address_space::UserPagePin>),
    // Only during promotion under the payload mutex, after allocation succeeds.
    Vacant,
}

#[inline(never)]
fn with_pinned_bytes<R>(
    pin: &narf_memory::address_space::UserPagePin,
    offset: usize,
    len: usize,
    read: impl FnOnce(&[u8]) -> R,
) -> R {
    // On the heap: a page of staging in this frame headed the frame
    // gate's worst direct-call path on both arches.
    let mut staging = alloc::vec![0u8; len];
    pin.copy_into(offset, &mut staging[..len]);
    read(&staging[..len])
}

#[derive(Debug)]
struct PipeFrame {
    page: Page,
    offset: usize,
    len: usize,
    packet: bool,
    mergeable: bool,
}

impl PipeFrame {
    fn with_data<R>(&self, max: usize, read: impl FnOnce(&[u8]) -> R) -> R {
        let len = self.len.min(max);
        match &self.page {
            Page::Owned(page) => {
                // SAFETY: the retained page's published range is immutable.
                read(unsafe { core::slice::from_raw_parts(page.pointer().add(self.offset), len) })
            }
            Page::Shared(page) => {
                // SAFETY: only published immutable ranges are exposed here.
                read(unsafe { core::slice::from_raw_parts(page.pointer().add(self.offset), len) })
            }
            Page::Pinned(pin) => with_pinned_bytes(pin, self.offset, len, read),
            Page::Vacant => unreachable!("pipe page promotion is synchronous"),
        }
    }

    fn reference(&mut self, len: usize) -> Result<Self, u64> {
        self.reference_with(len, || Arc::<OwnedPage>::try_new_uninit().map_err(|_| 12))
    }

    fn reference_with(
        &mut self,
        len: usize,
        allocate: impl FnOnce() -> Result<Arc<core::mem::MaybeUninit<OwnedPage>>, u64>,
    ) -> Result<Self, u64> {
        if matches!(self.page, Page::Owned(_)) {
            // Allocate before taking ownership out of the source. ENOMEM must
            // leave every byte and the original page owner intact.
            let mut shared = allocate()?;
            let slot = Arc::get_mut(&mut shared).expect("fresh pipe page reference");
            let Page::Owned(page) = core::mem::replace(&mut self.page, Page::Vacant) else {
                unreachable!("owned pipe page changed under its payload mutex")
            };
            slot.write(page);
            // SAFETY: the fresh allocation was initialized above, with the
            // unique page owner moved exactly once. No fallible operation or
            // suspension separates replacement of the source and publication.
            self.page = Page::Shared(unsafe { shared.assume_init() });
        }
        let page = match &self.page {
            Page::Shared(page) => Page::Shared(page.clone()),
            Page::Pinned(pin) => Page::Pinned(pin.clone()),
            _ => unreachable!("pipe reference requires shared backing"),
        };
        Ok(Self {
            page,
            offset: self.offset,
            len,
            packet: self.packet,
            mergeable: false,
        })
    }

    fn append(
        &mut self,
        len: usize,
        copy: impl FnOnce(&mut [u8]) -> Result<(), u64>,
    ) -> Result<(), u64> {
        assert!(self.mergeable && self.offset + self.len + len <= PIPE_BUF);
        // SAFETY: this buffer exclusively owns the unpublished tail. Readers
        // (including tee references) can only observe previously published
        // ranges, which do not overlap this mutable slice. The pipe lock
        // serializes writers. On failure the new range stays unpublished.
        let page = match &self.page {
            Page::Owned(page) => page,
            Page::Shared(page) => page.as_ref(),
            _ => unreachable!("pinned buffers never merge"),
        };
        // SAFETY: the unpublished tail is exclusively owned as described above.
        let dst = unsafe {
            core::slice::from_raw_parts_mut(page.pointer().add(self.offset + self.len), len)
        };
        copy(dst)?;
        self.len += len;
        Ok(())
    }
}

#[derive(Debug)]
pub struct PipeBufs {
    frames: TcbVec<PipeFrame>,
    slots: usize,
    bytes: usize,
    // Match Linux's two-entry tmp_page cache. Only exclusively owned drained
    // pages may be reused; tee/splice references must retain their contents.
    spare: [Option<OwnedPage>; 2],
    /// What `frames` has room for is charged to who made the room (`pipe->bufs`).
    _memory: narf_memory::KernelCharge,
}

impl Default for PipeBufs {
    fn default() -> Self {
        Self::new()
    }
}

impl PipeBufs {
    pub fn new() -> Self {
        let slots = PIPE_DEFAULT_BYTES / PIPE_BUF;
        let mut frames = TcbVec::new();
        frames.reserve(slots);
        Self {
            frames,
            slots,
            bytes: 0,
            spare: [None, None],
            _memory: narf_memory::KernelCharge::current_anyway(Self::array_bytes(slots)),
        }
    }
    /// What the array of [`Self::new`] takes.
    pub const NEW_ARRAY_BYTES: u64 = Self::array_bytes(PIPE_DEFAULT_BYTES / PIPE_BUF);

    /// What an array of `slots` buffers takes.
    pub const fn array_bytes(slots: usize) -> u64 {
        (slots * core::mem::size_of::<PipeFrame>()) as u64
    }
    pub fn len(&self) -> usize {
        self.bytes
    }
    /// Length and packet marker of the first published buffer.
    pub fn front_info(&self) -> Option<(usize, bool)> {
        self.frames.first().map(|frame| (frame.len, frame.packet))
    }
    pub fn reset(&mut self) {
        self.frames.clear();
        self.spare = [None, None];
        self.bytes = 0;
        self.slots = PIPE_DEFAULT_BYTES / PIPE_BUF;
    }
    pub fn is_empty(&self) -> bool {
        self.frames.is_empty()
    }
    pub fn capacity(&self) -> usize {
        self.slots * PIPE_BUF
    }
    pub fn is_full(&self) -> bool {
        self.frames.len() >= self.slots
    }

    fn take_spare(&mut self) -> Option<OwnedPage> {
        self.spare.iter_mut().find_map(Option::take)
    }

    fn cache_page(&mut self, page: OwnedPage) {
        if let Some(slot) = self.spare.iter_mut().find(|slot| slot.is_none()) {
            *slot = Some(page);
        }
    }

    /// `pipe_resize_ring`. `memory` is charged for the array of `slots` buffers.
    pub fn resize(&mut self, slots: usize, memory: narf_memory::KernelCharge) -> Result<(), u64> {
        if slots < self.frames.len() {
            return Err(16u64);
        }
        if slots > self.frames.capacity() {
            self.frames.reserve(slots - self.frames.len());
            self._memory = memory;
        }
        self.slots = slots;
        Ok(())
    }

    /// Linux merges only the write's page remainder, and only when it fits
    /// completely in the last mergeable buffer. Free bytes in earlier buffers
    /// cannot be reused until those buffers are retired.
    fn merge_len(&self, len: usize) -> usize {
        let remainder = len % PIPE_BUF;
        self.frames
            .last()
            .filter(|tail| tail.mergeable && tail.offset + tail.len + remainder <= PIPE_BUF)
            .map_or(0, |_| remainder)
    }

    pub fn write_with(
        &mut self,
        len: usize,
        packet: bool,
        copy: impl FnMut(usize, &mut [u8]) -> Result<(), u64>,
    ) -> Result<usize, u64> {
        self.write_internal(len, packet, true, copy)
    }

    /// Copy directly into owned pipe RAM. Fresh full pages avoid the clear
    /// that initialized-slice actors require. Only a successful complete copy
    /// turns such a page into a published PipeFrame or reusable spare.
    ///
    /// # Safety
    /// On Ok, `copy` must initialize exactly the requested byte count at its
    /// destination. It must access no bytes outside that range and retain no
    /// pointer or reference beyond the callback. The destination may be
    /// uninitialized and cannot be read before writing. Bytes from a failed
    /// callback stay unpublished; earlier complete pages remain committed.
    pub unsafe fn write_with_raw(
        &mut self,
        len: usize,
        packet: bool,
        copy: impl FnMut(usize, *mut u8, usize) -> Result<(), u64>,
    ) -> Result<usize, u64> {
        // SAFETY: the caller supplies the complete-initialization guarantee.
        unsafe { self.write_internal_raw::<true>(len, packet, true, copy) }
    }

    /// Buffered-provider fallback for a nonmergeable imported pipe buffer.
    pub fn write_unmerged(
        &mut self,
        len: usize,
        copy: impl FnMut(usize, &mut [u8]) -> Result<(), u64>,
    ) -> Result<usize, u64> {
        self.write_internal(len, false, false, copy)
    }

    /// Read a buffered provider directly into fresh, nonmergeable pipe pages.
    /// The actor may return a short prefix or EOF; only accepted bytes publish.
    pub fn fill_from(
        &mut self,
        len: usize,
        mut read: impl FnMut(usize, &mut [u8]) -> Result<usize, u64>,
    ) -> Result<usize, u64> {
        let mut total = 0;
        while total < len && !self.is_full() {
            let count = (len - total).min(PIPE_BUF);
            let page = match self.take_spare() {
                Some(page) => page,
                None => match OwnedPage::allocate() {
                    Ok(page) => page,
                    Err(_) if total != 0 => break,
                    Err(_) => return Err(12),
                },
            };
            let mut frame = PipeFrame {
                page: Page::Owned(page),
                offset: 0,
                len: 0,
                packet: false,
                mergeable: true,
            };
            let mut accepted = 0;
            let result = frame.append(count, |bytes| {
                accepted = read(total, bytes)?;
                if accepted > bytes.len() {
                    return Err(5);
                }
                Ok(())
            });
            if result.is_err() || accepted == 0 {
                if let Page::Owned(page) = frame.page {
                    self.cache_page(page);
                }
                if total == 0 {
                    result?;
                }
                break;
            }
            frame.len = accepted;
            frame.mergeable = false;
            self.frames.push(frame);
            self.bytes += accepted;
            total += accepted;
            if accepted < count {
                break;
            }
        }
        Ok(total)
    }

    fn write_internal(
        &mut self,
        len: usize,
        packet: bool,
        merge: bool,
        mut copy: impl FnMut(usize, &mut [u8]) -> Result<(), u64>,
    ) -> Result<usize, u64> {
        // SAFETY: false keeps every destination page fully initialized before
        // this adapter forms a slice. Published and cached pages are always
        // initialized, including those produced by the raw full-page path.
        unsafe {
            self.write_internal_raw::<false>(len, packet, merge, |offset, ptr, count| {
                copy(offset, core::slice::from_raw_parts_mut(ptr, count))
            })
        }
    }

    unsafe fn write_internal_raw<const UNINIT_FULL_PAGE: bool>(
        &mut self,
        len: usize,
        packet: bool,
        merge: bool,
        mut copy: impl FnMut(usize, *mut u8, usize) -> Result<(), u64>,
    ) -> Result<usize, u64> {
        let mut written = if merge { self.merge_len(len) } else { 0 };
        if written != 0 {
            self.frames
                .last_mut()
                .unwrap()
                .append(written, |dst| copy(0, dst.as_mut_ptr(), dst.len()))?;
            self.bytes += written;
        }
        while written < len && !self.is_full() {
            let count = (len - written).min(PIPE_BUF);
            let (page, uninit) = match self.take_spare() {
                Some(page) => (page, false),
                None => match if UNINIT_FULL_PAGE && count == PIPE_BUF {
                    OwnedPage::allocate_uninit()
                } else {
                    OwnedPage::allocate()
                } {
                    Ok(page) => (page, UNINIT_FULL_PAGE && count == PIPE_BUF),
                    Err(_) if written != 0 => break,
                    Err(_) => return Err(12u64),
                },
            };
            if let Err(errno) = copy(written, page.pointer(), count) {
                // An incomplete raw copy must never enter the initialized
                // page cache or a PipeFrame; dropping it releases the frame.
                if !uninit {
                    self.cache_page(page);
                }
                if written != 0 {
                    break;
                }
                return Err(errno);
            }
            let frame = PipeFrame {
                page: Page::Owned(page),
                offset: 0,
                len: count,
                packet,
                mergeable: merge && !packet,
            };
            self.frames.push(frame);
            self.bytes += count;
            written += count;
        }
        Ok(written)
    }

    pub fn front_len(&self, max: usize) -> usize {
        self.frames.first().map_or(0, |frame| frame.len.min(max))
    }
    pub fn with_front<R>(&self, max: usize, read: impl FnOnce(&[u8]) -> R) -> R {
        match self.frames.first() {
            Some(frame) => frame.with_data(max, read),
            None => read(&[]),
        }
    }
    /// Expose retained bytes only as a raw pointer: a user pin may be modified
    /// concurrently, so callers must use guarded assembly, never a Rust slice.
    /// The pointer is valid only during the callback and must not be written.
    pub fn with_front_raw<R>(&self, max: usize, read: impl FnOnce(*const u8, usize) -> R) -> R {
        let Some(frame) = self.frames.first() else {
            return read(core::ptr::null(), 0);
        };
        let pointer = match &frame.page {
            Page::Owned(page) => page.pointer().cast_const(),
            Page::Shared(page) => page.pointer().cast_const(),
            Page::Pinned(pin) => pin.kernel_pointer(),
            Page::Vacant => unreachable!("pipe page promotion is synchronous"),
        };
        // SAFETY: frame offsets and lengths are bounded by the retained page.
        read(unsafe { pointer.add(frame.offset) }, frame.len.min(max))
    }
    pub fn push_pinned(
        &mut self,
        pin: narf_memory::address_space::UserPagePin,
        offset: usize,
        len: usize,
    ) -> Result<(), u64> {
        assert!(offset < PIPE_BUF && len != 0 && len <= PIPE_BUF - offset);
        if self.is_full() {
            return Err(11);
        }
        let pin = Arc::try_new(pin).map_err(|_| 12u64)?;
        self.frames.push(PipeFrame {
            page: Page::Pinned(pin),
            offset,
            len,
            packet: false,
            mergeable: false,
        });
        self.bytes += len;
        Ok(())
    }

    pub fn push_file_page(&mut self, page: SplicePage) -> Result<usize, u64> {
        let len = page.len;
        self.push_pinned(page.pin, page.offset, len)?;
        Ok(len)
    }

    pub fn copy_out(&self, mut offset: usize, mut dst: &mut [u8]) {
        for frame in &self.frames {
            if offset >= frame.len {
                offset -= frame.len;
                continue;
            }
            let count = dst.len().min(frame.len - offset);
            match &frame.page {
                Page::Pinned(pin) => pin.copy_into(frame.offset + offset, &mut dst[..count]),
                Page::Owned(_) | Page::Shared(_) => frame.with_data(frame.len, |bytes| {
                    dst[..count].copy_from_slice(&bytes[offset..offset + count])
                }),
                Page::Vacant => unreachable!("pipe page promotion is synchronous"),
            }
            dst = &mut dst[count..];
            offset = 0;
            if dst.is_empty() {
                return;
            }
        }
        assert!(dst.is_empty());
    }

    pub fn read_span(&self, max: usize) -> (usize, usize) {
        let mut copied = 0;
        for frame in &self.frames {
            if copied == max {
                break;
            }
            let take = (max - copied).min(frame.len);
            if frame.packet {
                return (copied + take, copied + frame.len);
            }
            copied += take;
        }
        (copied, copied)
    }

    /// How much of `max` bytes is in the first `buffers` buffers, and whether there is a
    /// buffer behind the last one that has some of it.
    pub fn front_span(&self, buffers: usize, max: usize) -> (usize, bool) {
        let mut bytes = 0;
        let mut taken = 0;
        for frame in self.frames.iter().take(buffers) {
            if bytes == max {
                break;
            }
            bytes += frame.len.min(max - bytes);
            taken += 1;
        }
        (bytes, taken < self.frames.len())
    }

    pub fn commit(&mut self, mut count: usize) {
        assert!(count <= self.bytes);
        self.bytes -= count;
        while count != 0 {
            let front = self.frames.first_mut().unwrap();
            if count < front.len {
                front.offset += count;
                front.len -= count;
                break;
            }
            count -= front.len;
            let retired = self.frames.remove(0);
            match retired.page {
                Page::Owned(page) => self.cache_page(page),
                Page::Shared(page) => {
                    if let Ok(page) = Arc::try_unwrap(page) {
                        self.cache_page(page);
                    }
                }
                Page::Pinned(_) => {}
                Page::Vacant => unreachable!("pipe page promotion is synchronous"),
            }
        }
    }

    pub fn copy_prefix_to(&mut self, dst: &mut Self, max: usize) -> Result<usize, u64> {
        let mut copied = 0;
        for frame in self.frames.iter_mut() {
            if copied == max || dst.is_full() {
                break;
            }
            let count = (max - copied).min(frame.len);
            let reference = match frame.reference(count) {
                Ok(reference) => reference,
                Err(_) if copied != 0 => break,
                Err(errno) => return Err(errno),
            };
            dst.frames.push(reference);
            dst.bytes += count;
            copied += count;
        }
        Ok(copied)
    }

    pub fn move_prefix_to(&mut self, dst: &mut Self, max: usize) -> Result<usize, u64> {
        let mut moved = 0;
        while moved < max && !dst.is_full() && !self.is_empty() {
            let front = self.frames.first_mut().unwrap();
            let count = (max - moved).min(front.len);
            if count == front.len {
                dst.frames.push(self.frames.remove(0));
            } else {
                // Only the source retains append rights, beyond its original
                // end. The new destination view is immutable and nonmergeable.
                let reference = match front.reference(count) {
                    Ok(reference) => reference,
                    Err(_) if moved != 0 => break,
                    Err(errno) => return Err(errno),
                };
                dst.frames.push(reference);
                front.offset += count;
                front.len -= count;
            }
            self.bytes -= count;
            dst.bytes += count;
            moved += count;
        }
        Ok(moved)
    }
}

mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_pipe_page_cache_preserves_tee_contents() -> TestResult {
        let mut source = PipeBufs::new();
        if source.write_with(3 * PIPE_BUF, false, |offset, bytes| {
            bytes.fill((offset / PIPE_BUF + 1) as u8);
            Ok(())
        }) != Ok(3 * PIPE_BUF)
        {
            return TestResult::Fail("pipe cache fixture write failed");
        }
        let owned_pointer = |frame: &PipeFrame| match &frame.page {
            Page::Owned(page) => page.pointer() as usize,
            Page::Shared(page) => page.pointer() as usize,
            _ => 0,
        };
        let reusable = [
            owned_pointer(&source.frames[1]),
            owned_pointer(&source.frames[2]),
        ];
        let mut duplicate = PipeBufs::new();
        if source.copy_prefix_to(&mut duplicate, PIPE_BUF) != Ok(PIPE_BUF) {
            return TestResult::Fail("pipe cache fixture tee failed");
        }
        source.commit(3 * PIPE_BUF);
        if source.spare.iter().flatten().count() != 2 {
            return TestResult::Fail("pipe did not retain two exclusive drained pages");
        }
        if source.write_with(2 * PIPE_BUF, false, |_, bytes| {
            bytes.fill(0xa5);
            Ok(())
        }) != Ok(2 * PIPE_BUF)
            || source
                .frames
                .iter()
                .any(|frame| !reusable.contains(&owned_pointer(frame)))
        {
            return TestResult::Fail("pipe did not reuse its two cached pages");
        }
        if !duplicate.with_front(PIPE_BUF, |bytes| bytes.iter().all(|&byte| byte == 1)) {
            return TestResult::Fail("pipe page reuse overwrote a live tee reference");
        }
        source.reset();
        if source.spare.iter().any(Option::is_some) || !source.is_empty() {
            return TestResult::Fail("pipe reset retained cached pages");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "filesystem/pipe",
        smoke_pipe_page_cache_preserves_tee_contents
    );

    fn smoke_pipe_sharing_allocation_failure_keeps_unique_page() -> TestResult {
        let mut source = PipeBufs::new();
        if source.write_with(PIPE_BUF, false, |_, bytes| {
            bytes.fill(0x5a);
            Ok(())
        }) != Ok(PIPE_BUF)
        {
            return TestResult::Fail("pipe promotion fixture write failed");
        }
        let front = source.frames.first_mut().unwrap();
        let Page::Owned(page) = &front.page else {
            return TestResult::Fail("ordinary pipe write allocated shared page metadata");
        };
        let original = page.pointer();
        if !matches!(front.reference_with(PIPE_BUF, || Err(12)), Err(12)) {
            return TestResult::Fail("pipe promotion did not report allocation failure");
        }
        if !matches!(&front.page, Page::Owned(page) if page.pointer() == original)
            || !front.with_data(PIPE_BUF, |bytes| bytes.iter().all(|&byte| byte == 0x5a))
            || source.len() != PIPE_BUF
        {
            return TestResult::Fail("failed pipe promotion changed the source page");
        }
        let mut duplicate = PipeBufs::new();
        if source.copy_prefix_to(&mut duplicate, PIPE_BUF) != Ok(PIPE_BUF) {
            return TestResult::Fail("pipe promotion did not recover after allocation failure");
        }
        source.commit(PIPE_BUF);
        if source.spare.iter().any(Option::is_some)
            || !duplicate.with_front(PIPE_BUF, |bytes| bytes.iter().all(|&byte| byte == 0x5a))
        {
            return TestResult::Fail("shared pipe page was recycled before its last reference");
        }
        duplicate.commit(PIPE_BUF);
        if duplicate.spare.iter().flatten().count() != 1 {
            return TestResult::Fail("final pipe reference did not recover unique page reuse");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "filesystem/pipe",
        smoke_pipe_sharing_allocation_failure_keeps_unique_page
    );

    fn smoke_pipe_raw_copy_failure_never_publishes_uninitialized_page() -> TestResult {
        let mut pipe = PipeBufs::new();
        // SAFETY: successful callbacks initialize the entire supplied range;
        // the failing callback writes only inside its range and publishes none.
        let result = unsafe {
            pipe.write_with_raw(2 * PIPE_BUF, false, |offset, dst, count| {
                if offset == 0 {
                    core::ptr::write_bytes(dst, 0x5a, count);
                    Ok(())
                } else {
                    dst.write(0xa5);
                    Err(14)
                }
            })
        };
        if result != Ok(PIPE_BUF)
            || pipe.len() != PIPE_BUF
            || pipe.spare.iter().any(Option::is_some)
            || !pipe.with_front(PIPE_BUF, |bytes| bytes.iter().all(|&byte| byte == 0x5a))
        {
            return TestResult::Fail("failed raw page copy published or cached incomplete backing");
        }
        pipe.commit(PIPE_BUF);
        // SAFETY: the error callback writes one in-range byte. The preexisting
        // cached page remains fully initialized despite the rejected write.
        if unsafe {
            pipe.write_with_raw(PIPE_BUF, false, |_, dst, _| {
                dst.write(0xa5);
                Err(14)
            })
        } != Err(14)
            || !pipe.is_empty()
            || pipe.spare.iter().flatten().count() != 1
        {
            return TestResult::Fail("failed raw copy did not preserve initialized spare reuse");
        }
        let mut partial = PipeBufs::new();
        // SAFETY: the supplied three-byte destination is completely initialized.
        if unsafe {
            partial.write_with_raw(3, false, |_, dst, count| {
                core::ptr::write_bytes(dst, 0x11, count);
                Ok(())
            })
        } != Ok(3)
        {
            return TestResult::Fail("partial raw write fixture failed");
        }
        if partial.write_with(PIPE_BUF - 3, false, |_, bytes| {
            if bytes.iter().any(|&byte| byte != 0) {
                return Err(5);
            }
            bytes.fill(0x22);
            Ok(())
        }) != Ok(PIPE_BUF - 3)
        {
            return TestResult::Fail("partial raw page left an uninitialized append tail");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "filesystem/pipe",
        smoke_pipe_raw_copy_failure_never_publishes_uninitialized_page
    );
}
