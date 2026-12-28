# narf-graphics — display primitives

## Sources (public only)

All code is derived strictly from the references below.
**No GPL Linux source consulted.**

### Framebuffer / pixel primitives

- VESA Bochs Display Interface (BGA) and ramfb conventions for
  XRGB8888 layout — public.

### EDID

See `edid/specification/spec.md` — this crate's `edid.rs` is a thin
adapter that calls into the dedicated EDID parser.

### PSR / Adaptive-Sync DPCD registers

- **VESA DisplayPort Standard, Version 1.4a** — VESA. Public.
  §3.6 (eDP-specific DPCD block at 0x700..0x7FF), §3.6.6 (PSR
  DPCD register block: PSR_SUPPORT 0x70, PSR_VERSION 0x71,
  PSR_CAPS 0x72, PSR_CONFIGURATION 0x170, PSR_STATUS 0x2007,
  PSR_ERROR_STATUS 0x2008).
- **VESA Embedded DisplayPort (eDP) Standard, Version 1.5** —
  VESA. Public. §3.6.10 PSR2_CAPS at DPCD 0x2030.
- **VESA Adaptive-Sync over DisplayPort** — VESA TID. Public.
  Adaptive-Sync DPCD addresses (0x07000 version, 0x07001 capability)
  + the MSA-VSYNC-IGNORE bit at DPCD 0x05[6].

### DSC (Display Stream Compression)

- **VESA Display Stream Compression (DSC) Standard, Version 1.2a**
  (Jan 2017) — VESA. Public document. §3.4 (Picture Parameter Set
  layout — 128-byte register block prefixed to each compressed
  image; multi-byte numerics big-endian). §3.5 (Rate Control
  parameters: `rc_buf_thresh[14]`, `rc_range_parameters[15]`).
  §4.2 (slice partitioning and slice height/width constraints).
- **VESA DisplayPort Standard, Version 1.4a** — VESA. Public.
  §3.5.5 carries the PPS in the DP SDP secondary-data-packet
  stream that precedes a compressed video frame.

### DisplayPort AUX channel + DPCD

- **VESA DisplayPort Standard, Version 1.4a** — VESA. Public document.
  §2.9 (AUX channel transactions, command byte layout), §2.9.7
  (Native AUX Read/Write framing), §2.9.7.1.5 (I²C-over-AUX),
  §3.2 (Link Training state machine), §3.6 (DPCD register map:
  receiver capability field at 0x00000.., link configuration
  field at 0x00100.., sink status at 0x00200..).
- **VESA DisplayPort Standard, Version 2.0** — VESA. Public.
  Referenced for forward-compatibility constants (UHBR rates).

## Scope

### Landed
- 32-bit XRGB8888 framebuffer + drawing primitives (rect fill,
  blit, font rendering).
- Console scrolling shifts the RAM character grid and paints only changed
  cells, without framebuffer reads. Palette changes and access through
  `FbConsole::fb_mut` force a complete text-region repaint on the next scroll.
  A completed VT switch repaints the whole text region at once
  (`FbConsole::repaint_all`, reached as `console::repaint_installed` on the
  installed console), redrawing every cell from the RAM character grid
  without scrolling or moving the cursor — the previous scanout owner's
  pixels are overwritten, so they cannot linger as ghost text.
- Cursor compositor + boot splash: the end-of-boot splash pins a header
  (title bar, then one sloth tile per CPU, Tux-style, capped at what fits
  across the framebuffer width; a single tile is centered) above the
  console's text region, so the boot log keeps scrolling below it and
  can never paint over the sloths; the status panel's bottom band is kept
  free of console text the same way,
  and the virtio-gpu early splash paints the same lying sloth, larger,
  centered. Artwork is decoded at authoring time from
  `graphics/assets/narf-sloth-lying.png` into raw RGB565 blobs
  (`graphics/tools/gen_boot_logo.py`); the kernel carries no image
  decoder.
- EDID adapter (delegates to `narf-edid`).
- DSC PPS codec (`dsc`): clean-room Picture Parameter Set encoder
  + decoder for the 128-byte register block. Surfaces version,
  bits-per-component / linebuf-depth, bits-per-pixel (in 1/16
  units), pic + slice dimensions, chunk size, initial xmit/dec
  delays, scale increments, NFL/slice/initial/final BPG offsets,
  flatness QP range, RC model size, the 14-entry rc_buf_thresh
  array, and the 15-entry rc_range_parameters with a packing
  helper for the 5b bpg_offset / 5b max_qp / 5b min_qp form.
  Round-trip exercised by a 4K 8 bpc @ 8 bpp test vector.
- DisplayPort AUX bytestream codec (`dp_aux`): Native AUX Read /
  Write request builders, I²C-over-AUX request builder (with the
  Middle-Of-Transaction flag used during EDID readback over DP),
  reply-byte decoder. DPCD register-address constants for receiver
  capability (REV / MAX_LINK_RATE / MAX_LANE_COUNT), link
  configuration (LINK_BW_SET / LANE_COUNT_SET / TRAINING_PATTERN_SET
  / TRAINING_LANE0..3_SET), sink status (SINK_COUNT /
  LANE0_1_STATUS / LANE2_3_STATUS / LANE_ALIGN_STATUS_UPDATED), and
  power management (SET_POWER). Link-rate constants for RBR / HBR /
  HBR2 / HBR3, training-pattern values (TPS1..TPS4), and lane-status
  bit helpers.

### Out of scope (deferred)
- The AUX line encoder (Manchester encoding at 1 Mb/s) — handled by
  the SoC's DP PHY/AUX IP (Intel SBI, AMD DCN). Our codec produces
  the bytestream those blocks expect.
- DSC (Display Stream Compression) bitstream encoder — landed only
  if a target panel demands it.

## 3. Public interface

`console::BootFramebufferAdmission` serializes monotonic boot publication
history with permanent exclusion. `new()` starts open; `publish()` records
history and refuses after closure. `close_if_never(clear)` closes only before
any successful publication and with a positive current exclusion; `is_closed()`
observes the result. Closure has no reopen operation. Withdrawing a mapping or
resetting a test console cannot erase publication history.

`console::close_boot_framebuffer_console()` uses the same admission lock as
`install_fb_console`. It refuses a currently or previously installed boot
console; successful closure prevents subsequent boot-console publication.
The framebuffer owner separately closes its boot-mapping publication under
its own shared history gate before acknowledging serial/headless reset
exclusion. No lock spans a hardware reset wait. These gates do not revoke
previous raw framebuffer pointers or authorize destructive GPU reset: callers
must independently own the function, backing and reset protocol. Tests use
local gate instances and never close or reset the actual global gates.

`vt::unimap::UniMap` is a font's map from characters to glyphs (`consolemap.c`):
`code_page_437()`, `insert`, `pairs`, `glyph` with Linux's replacements for characters
that the font lacks, `character` for the reverse, and `bytes` for a character set
(`Charset`) of `ESC (`. `vt::ucs` says which characters are two columns wide or none, and
which two make one (`ucs.c`), after Unicode 16.0.

`vt::font::Font` is a console font of 256 or 512 glyphs, at most 64x128:
`Font::built_in()` has the 8x8 glyphs of code page 437, `Font::new` and `export`
take and give the layout of `KDFONTOP`. `Framebuffer::draw_glyph` draws one.

`vt::vc::Vc` is the screen of one virtual terminal (`struct vc_data`): cells of a glyph
and an attribute, the character of each, cursor, modes, tab stops, palette, font and
map. It draws nothing, allocates only in `new`, `resize`, `refit_newest` and `set_font`,
and tells whoever draws which rows changed (`take_dirty`). `Vc::print` writes the text of
a kernel message.

`Vc::write(bytes)` (`vt::escape`) is the terminal emulation of `drivers/tty/vt/vt.c`. The
answer is how many bytes it took, and a `narf_console::vt::VtEvent` if the last of them
asks for something that is not about the screen. It also stops once it has moved or erased
65536 cells, since the console is locked meanwhile. Numbers in control sequences are bounded,
there are at most 16 in one, and coordinates are clamped to the screen.

`console::repaint_installed(vt)` puts the text of the VT in the
foreground (`narf_console::shown_vt`) on the installed framebuffer console and
redraws its whole text region (`FbConsole::repaint_all`), or paints
nothing if that VT is in graphics mode; it is the VT-switch repaint hook, and a no-op
when no console is installed. `FbConsole` keeps a `Vc` for every VT that had output or was
shown. `console::print(bytes)`, for kernel text, and `console::write_vt(vt, bytes)`
change the cells in memory, and `console::prepare_vt(vt)`
allocates the screen with no lock held. `console::draw()` then draws the cells of the
shown VT that differ from what was drawn there last, 8192 pixels at most under the
console's lock at a time, and as many cells that it only looks at; a dying CPU draws in `print`, and only tries the lock.
`console::install_hooks()` has `narf_console` use all of them, and the ioctls about fonts,
their maps and the colors (`narf_console::vt::VtFontOps`). A font belongs to a VT, which gets
as many columns and rows as there is room for. A font or a size that makes more than
2097152 cells is refused (`vc_do_resize`). `console::cursor::blink()` turns the
cursor of the shown VT on or off and says for how many milliseconds, `None` while none
blinks: a VT in graphics mode or without its framebuffer has no timer. The console shows
a selection (`narf_console::vt::VtSelectOps`), and forgets it with the next output, switch
or change of size. While `narf_console::vt::blanked()`, nothing but the background is drawn. Between `console::set_painting(false)` and
`set_painting(true)`, while a display driver has the pixels, the console goes on
keeping the text and touches no pixel; `repaint_installed` then paints what was
written meanwhile. `set_reserved` fits every screen, and a newly
installed console takes over those of the one it replaces, as many rows as fit,
the newest up to the cursor first. `console::VT_TEXT_OPS` gives `/dev/vcs*` access to the text, and
`VT_RESIZE` its size, which stays in the top left of the text region;
the rest of that region is cleared, and nothing is painted while the VT
is in graphics mode.

`FbConsole::set_reserved(header_px, footer_px)` pins a header below the
32px top band (`console::TOP_BAND_PX`) and keeps a footer at the bottom
free of text, shrinking the text grid to the rows that fit between them.
The newest text is kept (rows that no longer fit fall off the top, as if
scrolled), the new text region is drawn with the next `draw`, and bands the
console gives up are cleared once and then belong to the caller. A
request that would leave no row is clamped (footer dropped first, then the
header trimmed) so at least one row survives. `console::reserve_footer(px,
min_width)` registers a bottom panel's band: the installed console shrinks
at once and every later `install_fb_console` applies it, except on
framebuffers narrower than `min_width`. `splash::render` pins
`splash::HEADER_BOTTOM` (title bar + accent rule + sloth row) this way and
paints it with `splash::paint_header`; all splash text is ASCII, since the
8x8 font has no glyphs beyond it.

The title bar shows, on the left, the version, the commit the kernel was
built from (`BootInfo::commit`, which `cargo narf` writes into the linked
image; `-dirty` marks uncommitted changes) and the
architecture. On the right it shows the CPU model (`BootInfo::cpu_model`,
without trademark signs, graphics, clock and core count), CPUs, memory
(`BootInfo::mem_bytes`), NUMA nodes, drivers, the enforcer and, only when it
is not zero, the number of drivers and boot steps that failed to start
(`BootInfo::problems`, white on red). Where they do not all fit, facts are
dropped one at a time in this order: CPU model, enforcer, NUMA nodes,
drivers, memory, CPUs, problems.

`logo::blit` / `logo::blit_centered` copy a `Logo` (raw RGB565
little-endian pixels, row-major, no header) into a `Framebuffer`,
skipping pixels equal to `logo::TRANSPARENT_KEY` and clipping at the
edges via `draw_pixel` — the blit never writes out of bounds, even on
a framebuffer smaller than the logo. `BOOT_TILE` is the lying sloth
on a transparent ground, 80x41, so it sits on the panel background like
the Linux penguins.
`logo::draw_cpu_tiles` draws one `BOOT_TILE` per CPU at a
caller-chosen row, capped by `logo::tiles_that_fit`: tiles are never
shrunk to squeeze more in and never wrapped to a second row. A
count of 0 draws one tile, and a single tile is centered
horizontally. `logo::SPLASH_SLOTH` is the same art at 352x182,
the centered early-splash logo. The blobs are generated by
`graphics/tools/gen_boot_logo.py` from
`graphics/assets/narf-sloth-lying.png`, never hand-written; `--check`
verifies the checked-in blobs match a fresh regeneration
byte-for-byte.
