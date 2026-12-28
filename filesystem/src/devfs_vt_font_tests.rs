// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The font ioctls over a console that only remembers what it got.

use crate::devfs_vt_font::*;
use crate::FsError;
use alloc::vec;
use alloc::vec::Vec;
use narf_console::vt::{
    screen_map, set_screen_map, VtFont, VtFontError, VtFontOps, VtPalette, VtUniPair,
};
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::SharedRegistryLock;

/// The VT of the tests.
const VT: u32 = 9;

static FONT: SharedRegistryLock<Option<VtFont>> = SharedRegistryLock::new(None);
static MAP: SharedRegistryLock<Vec<VtUniPair>> = SharedRegistryLock::new(Vec::new());
static COLORS: SharedRegistryLock<VtPalette> = SharedRegistryLock::new([[0; 3]; 16]);

static OPS: VtFontOps = VtFontOps {
    font: |_, pitch| match FONT.lock().clone() {
        Some(font) if font.height > pitch => Err(VtFontError::TooHigh),
        Some(font) => Ok(font),
        None => Err(VtFontError::NoConsole),
    },
    set_font: |_, font| {
        *FONT.lock() = Some(font.clone());
        Ok(())
    },
    set_named_font: |_, name| match name {
        None | Some(b"boot") => Ok(()),
        Some(_) => Err(VtFontError::Unknown),
    },
    map: |_| Some(MAP.lock().clone()),
    set_map: |_, pairs| {
        match pairs {
            Some(pairs) => MAP.lock().extend_from_slice(pairs),
            None => MAP.lock().clear(),
        }
        true
    },
    glyph: |_, c| u16::try_from(c).ok().filter(|&c| c < 0x200),
    palette: || Some(*COLORS.lock()),
    set_palette: |palette| *COLORS.lock() = *palette,
};

/// The console of the tests, for as long as the value is there.
struct Console(Option<&'static VtFontOps>);

impl Console {
    fn install() -> Self {
        *FONT.lock() = None;
        MAP.lock().clear();
        Self(narf_console::vt::__test_swap_font_ops(Some(&OPS)))
    }
}

impl Drop for Console {
    fn drop(&mut self) {
        let _ = narf_console::vt::__test_swap_font_ops(self.0);
        *FONT.lock() = None;
        *MAP.lock() = Vec::new();
    }
}

fn call<T: ?Sized>(cmd: u32, arg: &mut T) -> Result<u64, FsError> {
    ioctl(
        true,
        VT,
        cmd,
        core::ptr::from_mut(arg).cast::<u8>() as usize,
    )
}

/// `struct console_font_op`.
#[repr(C)]
struct Op {
    op: u32,
    flags: u32,
    size: [u32; 3],
    data: usize,
}

fn font_op(op: u32, size: [u32; 3], data: Option<&mut [u8]>) -> (Result<u64, FsError>, [u32; 3]) {
    let mut arg = Op {
        op,
        flags: 0,
        size,
        data: data.map_or(0, |data| data.as_mut_ptr() as usize),
    };
    let answer = call(KDFONTOP, &mut arg);
    (answer, arg.size)
}

/// `KDFONTOP` sets a font and gives it back, and answers what does not fit as Linux does.
fn smoke_vt_font_ioctl_round_trip() -> TestResult {
    const INVALID: Result<u64, FsError> = Err(FsError::InvalidData);
    let _console = Console::install();
    let mut data: Vec<u8> = (0..32 * 512u32).map(|n| (n / 7) as u8).collect();
    let mut back = vec![0u8; data.len()];
    let refused = [
        font_op(0, [8, 16, 512], None).0,
        font_op(0, [8, 33, 256], Some(&mut data)).0,
        font_op(0, [65, 16, 256], Some(&mut data)).0,
        font_op(0, [8, 16, 513], Some(&mut data)).0,
        font_op(3, [8, 16, 256], Some(&mut data)).0,
    ];
    let unknown = font_op(6, [8, 16, 256], None).0;
    let set = font_op(0, [8, 16, 512], Some(&mut data)).0;
    let small = [
        font_op(1, [8, 16, 256], Some(&mut back)).0,
        font_op(1, [8, 15, 512], Some(&mut back)).0,
        font_op(5, [8, 8, 512], Some(&mut back)).0,
    ];
    let sizes = font_op(1, [64, 32, 0], None);
    let get = font_op(1, [64, 32, 512], Some(&mut back));
    // The structure of an i386 program is 24 bytes, with a pointer of four.
    let mut compat = [1u32, 0, 64, 32, 0, 0, 0x55AA];
    let compat_get = call(KDFONTOP32, &mut compat);
    let mut names = [*b"boot\0", *b"none\0"];
    let named = names.each_mut().map(|name| font_op(2, [0; 3], Some(name)));
    let mut arg = [0u32; 8];
    let barred = [KDFONTOP, PIO_UNIMAPCLR, PIO_CMAP, PIO_SCRNMAP]
        .map(|cmd| ioctl(false, VT, cmd, arg.as_mut_ptr() as usize));
    if barred != [Err(FsError::OperationNotPermitted); 4] {
        return TestResult::Fail("a change needs no permission");
    }
    if refused != [INVALID; 5] || unknown != Err(FsError::NotImplemented) {
        return TestResult::Fail("KDFONTOP took a font that no console has");
    }
    if set != Ok(0) || small != [Err(FsError::NoSpace); 3] {
        return TestResult::Fail("KDFONTOP did not take a font, or gives one that has no room");
    }
    if sizes != (Ok(0), [8, 16, 512]) || get != (Ok(0), [8, 16, 512]) || back != data {
        return TestResult::Fail("KDFONTOP does not give back the font");
    }
    if compat_get != Ok(0) || compat != [1, 0, 8, 16, 512, 0, 0x55AA] {
        return TestResult::Fail("KDFONTOP of an i386 program has another structure");
    }
    if named != [(Ok(0), [8, 16, 0]), (Err(FsError::NotFound), [0; 3])] {
        return TestResult::Fail("KD_FONT_OP_SET_DEFAULT does not go by the name");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/vt", smoke_vt_font_ioctl_round_trip);

/// `struct unimapdesc`.
#[repr(C)]
struct Desc {
    count: u16,
    entries: usize,
}

/// The Unicode map of a font: `PIO_UNIMAPCLR`, `PIO_UNIMAP` and `GIO_UNIMAP`.
fn smoke_vt_unimap_ioctls() -> TestResult {
    let _console = Console::install();
    let mut pairs = [[0x41u16, 1], [0x263a, 2]];
    let map = |cmd: u32, count: u16, pairs: &mut [[u16; 2]]| {
        let mut desc = Desc {
            count,
            entries: pairs.as_mut_ptr() as usize,
        };
        (call(cmd, &mut desc), desc.count)
    };
    let set = map(PIO_UNIMAP, 2, &mut pairs);
    let none = map(PIO_UNIMAP, 0, &mut []);
    let (mut one, mut all) = ([[0u16; 2]; 2], [[0u16; 2]; 3]);
    let short = map(GIO_UNIMAP, 1, &mut one);
    let whole = map(GIO_UNIMAP, 3, &mut all);
    let cleared = call(PIO_UNIMAPCLR, &mut [0u16; 3]);
    let empty = map(GIO_UNIMAP, 3, &mut one);
    // `{ u16 entry_ct; u32 entries; }`, and nothing to copy.
    let mut compat = [0x0003u16, 0, 0, 0];
    let compat_get = call(GIO_UNIMAP32, &mut compat);
    if set.0 != Ok(0) || none.0 != Ok(0) {
        return TestResult::Fail("PIO_UNIMAP failed");
    }
    if short != (Err(FsError::OutOfMemory), 2) || one != [pairs[0], [0; 2]] {
        return TestResult::Fail("GIO_UNIMAP does not say how many entries there are");
    }
    if whole != (Ok(0), 2) || all != [pairs[0], pairs[1], [0; 2]] {
        return TestResult::Fail("GIO_UNIMAP does not give the map");
    }
    if cleared != Ok(0) || empty != (Ok(0), 0) || compat_get != Ok(0) || compat[0] != 0 {
        return TestResult::Fail("PIO_UNIMAPCLR left something in the map");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/vt", smoke_vt_unimap_ioctls);

/// The screen map, as glyphs and as characters, and the palette.
fn smoke_vt_screen_map_and_color_ioctls() -> TestResult {
    let _console = Console::install();
    let before = screen_map();
    let mut glyphs = [0u8; 256];
    glyphs[0x41] = 0x42;
    let set = call(PIO_SCRNMAP, &mut glyphs);
    let mut wide = [0u16; 256];
    let got = call(GIO_UNISCRNMAP, &mut wide);
    let direct = (wide[0x40], wide[0x41]);
    (wide[0x40], wide[0x41], wide[0x42]) = (0x41, 0x123, 0x3b1);
    let set_wide = call(PIO_UNISCRNMAP, &mut wide);
    let mut narrow = [0u8; 256];
    let got_narrow = call(GIO_SCRNMAP, &mut narrow);
    set_screen_map(&before);
    if [set, got, set_wide, got_narrow] != [Ok(0); 4] || direct != (0xf000, 0xf042) {
        return TestResult::Fail("PIO_SCRNMAP does not name places in the font");
    }
    if narrow[0x40..=0x42] != [0x41, 0, 0] {
        return TestResult::Fail("GIO_SCRNMAP does not give the glyphs below 256");
    }
    let mut colors: [u8; 48] = core::array::from_fn(|n| n as u8);
    let mut back = [0u8; 48];
    let answers = [call(PIO_CMAP, &mut colors), call(GIO_CMAP, &mut back)];
    if answers != [Ok(0); 2] || back != colors || COLORS.lock()[1] != [3, 4, 5] {
        return TestResult::Fail("PIO_CMAP and GIO_CMAP have other colors");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/vt", smoke_vt_screen_map_and_color_ioctls);
