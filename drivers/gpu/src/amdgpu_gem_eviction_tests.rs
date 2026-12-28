// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Which buffers the evictions see: on an LRU card (`set_lru_eviction`,
//! Navi48) every live buffer of the card, as TTM walks its LRU, so one
//! only a framebuffer holds (CREATE_DUMB, ADDFB2, the handle closed) moves
//! too; elsewhere the opens' handle tables, as before. In both cases the
//! walk is coldest first: a buffer a recent CS named survives while an
//! older untouched one is evicted.
use super::*;
use narf_kernel_test::{kernel_test_in, TestResult};

/// A registered client heap on `card` with LRU evictions on, over
/// test-owned memory, withdrawn on drop.
struct LruHeap {
    card: u32,
    _memory: alloc::vec::Vec<u8>,
}
impl LruHeap {
    fn new(card: u32) -> Option<Self> {
        let mut memory = alloc::vec![0u8; 16 * 4096];
        let map = narf_bus::MmioRegion {
            phys: narf_memory::PhysAddr::new(0xb800_0000),
            virt: memory.as_mut_ptr() as u64,
            len: memory.len() as u64,
            kind: narf_bus::BarKind::Mmio64 { prefetchable: true },
        };
        // SAFETY: this test exclusively owns memory until the registered heap
        // and every object have been dropped; no hardware accesses these
        // mappings.
        let pool =
            unsafe { crate::amdgpu_vram::Pool::from_owned_range(map, 0x8_0000_0000) }.ok()?;
        register_vram_heap(
            card,
            VramHeap {
                pool,
                fb_base: 0x8_0000_0000,
                fb_offset: 0x8_0000_0000,
                unmapped: None,
            },
        );
        set_lru_eviction(card, true);
        Some(Self {
            card,
            _memory: memory,
        })
    }
}
impl Drop for LruHeap {
    fn drop(&mut self) {
        unregister_vram_heap(self.card);
        set_lru_eviction(self.card, false);
    }
}

fn evictions_take_the_coldest_buffer_first() -> TestResult {
    const CARD: u32 = 0xe1c9;
    let Some(_heap) = LruHeap::new(CARD) else {
        return TestResult::Fail("heap");
    };
    let state = GemState::for_card(CARD);
    let mut buffers = alloc::vec::Vec::new();
    for _ in 0..3 {
        let Ok((handle, _, _)) = state.create_dumb(64, 4, 32) else {
            return TestResult::Fail("buffers");
        };
        let Some(object) = state.get(handle) else {
            return TestResult::Fail("buffers");
        };
        buffers.push(object);
    }
    // Stamps out of creation order: the second buffer is coldest.
    buffers[0].set_last_used_ns(300);
    buffers[1].set_last_used_ns(100);
    buffers[2].set_last_used_ns(200);
    let (touched, result) = narf_scheduler::block_on_spin(async {
        let gate = lock_placement(CARD).await;
        evict_all(&gate).await
    });
    if result.is_err()
        || touched.len() != 3
        || !narf_lib::tcb_arena::TcbArc::ptr_eq(&touched[0].0, &buffers[1])
        || !narf_lib::tcb_arena::TcbArc::ptr_eq(&touched[1].0, &buffers[2])
        || !narf_lib::tcb_arena::TcbArc::ptr_eq(&touched[2].0, &buffers[0])
    {
        return TestResult::Fail("eviction did not walk coldest first");
    }
    restore_domains(touched);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/render-abi",
    evictions_take_the_coldest_buffer_first
);

fn a_recently_used_buffer_survives_eviction() -> TestResult {
    const CARD: u32 = 0xe1ca;
    let Some(_heap) = LruHeap::new(CARD) else {
        return TestResult::Fail("heap");
    };
    let state = GemState::for_card(CARD);
    // The hot buffer is created first (older creation stamp) and the cold
    // one second: without the touch, the hot buffer would evict first.
    let Ok((hot_handle, _, _)) = state.create_dumb(64, 4, 32) else {
        return TestResult::Fail("hot buffer");
    };
    let Ok((cold_handle, _, _)) = state.create_dumb(64, 4, 32) else {
        return TestResult::Fail("cold buffer");
    };
    let (Some(hot), Some(cold)) = (state.get(hot_handle), state.get(cold_handle)) else {
        return TestResult::Fail("buffers");
    };
    if hot.system() || cold.system() {
        return TestResult::Fail("buffers did not start in VRAM");
    }
    // Deterministic stamps: the hot buffer is older, the cold one newer.
    hot.set_last_used_ns(100);
    cold.set_last_used_ns(200);
    // Naming the hot buffer in a lookup makes it the hottest: a CS that
    // validates it must not lose it to the next eviction.
    if state.lookup(hot_handle).is_none() || hot.last_used_ns() <= cold.last_used_ns() {
        return TestResult::Fail("a lookup did not mark the buffer used");
    }
    narf_scheduler::block_on_spin(async {
        let gate = lock_placement(CARD).await;
        evict_visible_locked(&gate, || true);
    });
    if !cold.system() || hot.system() {
        return TestResult::Fail("eviction took the recently used buffer");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/render-abi",
    a_recently_used_buffer_survives_eviction
);

fn evictions_walk_every_buffer_of_an_lru_card() -> TestResult {
    const CARD: u32 = 0xe1c0;
    struct Registered;
    impl Drop for Registered {
        fn drop(&mut self) {
            unregister_vram_heap(CARD);
            set_lru_eviction(CARD, false);
        }
    }
    let mut memory = alloc::vec![0u8; 16 * 4096];
    let map = narf_bus::MmioRegion {
        phys: narf_memory::PhysAddr::new(0xb800_0000),
        virt: memory.as_mut_ptr() as u64,
        len: memory.len() as u64,
        kind: narf_bus::BarKind::Mmio64 { prefetchable: true },
    };
    // SAFETY: this test exclusively owns memory until the registered heap and
    // every object have been dropped; no hardware accesses these mappings.
    let pool = unsafe { crate::amdgpu_vram::Pool::from_owned_range(map, 0x8_0000_0000) }.unwrap();
    let _registered = Registered;
    register_vram_heap(
        CARD,
        VramHeap {
            pool,
            fb_base: 0x8_0000_0000,
            fb_offset: 0x8_0000_0000,
            unmapped: None,
        },
    );
    let state = GemState::for_card(CARD);
    let evict = || {
        narf_scheduler::block_on_spin(async {
            let gate = lock_placement(CARD).await;
            evict_all(&gate).await
        })
    };
    // A dumb buffer whose handle is closed while a framebuffer (here, the
    // Arc a `Framebuffer::bo` holds) keeps it.
    let held = |state: &GemState| {
        let (handle, _, _) = state.create_dumb(64, 4, 32).ok()?;
        let object = state.get(handle)?;
        state.destroy_dumb(handle).then_some(object)
    };
    let Some(fb_only) = held(&state) else {
        return TestResult::Fail("framebuffer-only buffer");
    };
    // Not an LRU card: the handle tables do not hold it, so it stays.
    let (touched, result) = evict();
    restore_domains(touched);
    if result.is_err() || fb_only.system() {
        return TestResult::Fail("handle-table eviction changed");
    }
    set_lru_eviction(CARD, true);
    let Some(again) = held(&state) else {
        return TestResult::Fail("second framebuffer-only buffer");
    };
    let (touched, result) = evict();
    if result.is_err()
        || !fb_only.system()
        || !again.system()
        || touched.len() != 2
        || !touched
            .iter()
            .any(|(o, _)| narf_lib::tcb_arena::TcbArc::ptr_eq(o, &fb_only))
    {
        return TestResult::Fail("LRU eviction missed a framebuffer-only buffer");
    }
    restore_domains(touched);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/render-abi",
    evictions_walk_every_buffer_of_an_lru_card
);
