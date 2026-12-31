# Flattened Device Tree (FDT) parser

> Status: **v0.1**.

Parses the Devicetree-Specification-v0.4 / FDT-v17 blob. The
parser is byte-stream-only — callers hand it a slice covering
the DTB; it doesn't try to map physical memory itself. Bytes
are stored big-endian by the spec; every read goes through a
`be_*` helper.

## 1. Header (40 bytes, big-endian)

| offset | field             | meaning                              |
|--------|-------------------|--------------------------------------|
| 0      | magic             | `0xD00D_FEED`                        |
| 4      | totalsize         | total blob length                    |
| 8      | off_dt_struct     | offset of struct block               |
| 12     | off_dt_strings    | offset of strings block              |
| 16     | off_mem_rsvmap    | offset of memory-reserve map         |
| 20     | version           | FDT version (≥ 17 expected)          |
| 24     | last_comp_version | minimum compatible version           |
| 28     | boot_cpuid_phys   | physical CPU ID of the boot CPU      |
| 32     | size_dt_strings   | strings block length                 |
| 36     | size_dt_struct    | struct block length                  |

## 2. Struct block tokens (32-bit big-endian)

| token         | value       | meaning                              |
|---------------|-------------|--------------------------------------|
| `FDT_BEGIN_NODE` | `0x0000_0001` | followed by NUL-terminated unit-name, then padded to 4 |
| `FDT_END_NODE`   | `0x0000_0002` | closes the most-recently-opened node  |
| `FDT_PROP`       | `0x0000_0003` | followed by `len:u32_be`, `nameoff:u32_be`, payload (padded) |
| `FDT_NOP`        | `0x0000_0004` | skip                                  |
| `FDT_END`        | `0x0000_0009` | end of struct block                   |

Property names live in the strings block; `nameoff` is an
offset into that block.

## 3. Memory-reserve map

After the header at `off_mem_rsvmap`, a sequence of
`(addr: u64_be, size: u64_be)` pairs terminated by an
all-zeros pair. The map has no size field: it ends at the
first block boundary after it (the nearer of the struct /
strings block starts, or `totalsize`). A scan that reaches
that boundary without a terminator is malformed, and
`copy_reservations` reports it as `None` instead of parsing
struct-block words as reservations.

## 4. Public API

```rust
pub struct Header {
    pub magic:             u32,
    pub totalsize:         u32,
    pub off_dt_struct:     u32,
    pub off_dt_strings:    u32,
    pub off_mem_rsvmap:    u32,
    pub version:           u32,
    pub last_comp_version: u32,
    pub boot_cpuid_phys:   u32,
    pub size_dt_strings:   u32,
    pub size_dt_struct:    u32,
}

pub fn parse_header(blob: &[u8]) -> Option<Header>;

pub struct Reservation {
    pub addr: u64,
    pub size: u64,
}

pub fn copy_reservations(blob: &[u8], out: &mut [Reservation]) -> Option<usize>;

pub struct ReservedRegion {
    pub addr: u64,
    pub size: u64,
    pub no_map: bool,
    pub reusable: bool,
}

/// Decode static `reg` entries below `/reserved-memory`.
pub fn copy_reserved_memory_ranges(
    blob: &[u8],
    out: &mut [ReservedRegion],
) -> usize;

/// Walk every node in the struct block, calling `f` once per
/// node with its full path (e.g. `/cpus/cpu@0`) and a
/// `PropIter` over its properties.
pub fn walk_nodes<F: FnMut(&Path<'_>, PropIter<'_>)>(blob: &[u8], f: F);

pub struct Path<'a> { /* opaque, stack-allocated */ }
impl Path<'_> {
    pub fn matches(&self, path: &[&str]) -> bool;
    pub fn last_segment(&self) -> &str;
    pub fn depth(&self) -> u8;
    pub fn segment(&self, index: usize) -> Option<&str>;
}

pub struct PropIter<'a> { /* opaque */ }
impl<'a> Iterator for PropIter<'a> {
    type Item = (&'a str, &'a [u8]);
}

/// `walk_with_translation` hands its callback the bus of the visited node.
/// `translate` takes a `reg` or `ranges` parent address up through every
/// ancestor's `ranges` (`of_translate_address`; a bus without the property
/// refuses). `translate_dma` takes the parent address of a `dma-ranges` up
/// through every ancestor's `dma-ranges` (`of_translate_dma_address`; a bus
/// without the property passes it through).
impl Translator<'_> {
    pub fn translate(&self, addr: u64) -> Option<u64>;
    pub fn translate_dma(&self, addr: u64) -> Option<u64>;
}

/// Convenience helpers atop `walk_nodes`:

/// Capacity of the owned buffer `chosen_bootargs` returns. Matches
/// the boot store's `CMDLINE_CAP` and Linux's `COMMAND_LINE_SIZE`.
pub const BOOTARGS_CAP: usize = 2048;

/// Look up `/chosen` and copy `bootargs` into an owned buffer if
/// present. A value longer than `BOOTARGS_CAP` is truncated to
/// exactly `BOOTARGS_CAP` bytes, so a full-width result signals the
/// clip to the caller (the boot store's keep-limit is one byte
/// below the cap, so a clipped value trips its truncation warning
/// instead of fitting silently).
pub fn chosen_bootargs(blob: &[u8]) -> Option<Bytes<BOOTARGS_CAP>>;

/// Decode Linux's 32-bit or 64-bit initrd start/end properties.
pub fn chosen_initrd_range(blob: &[u8]) -> Option<Reservation>;

/// Return the `(base, size)` of every `/memory@*` `reg` cell.
pub fn copy_memory_ranges(blob: &[u8], out: &mut [Reservation]) -> usize;

/// Return the path of the node that `chosen.stdout-path` points
/// at, copied into the caller's buffer (NUL-terminated).
pub fn chosen_stdout_path(blob: &[u8], out: &mut [u8]) -> usize;

/// One enabled `arm,pl011`, `reg` translated through parent
/// `ranges` to a CPU physical base. `clock_hz` is the `uartclk`
/// rate only when the tree states one (a `clock-frequency` on the
/// node or its fixed-clock provider); a clock-controller provider
/// yields `None`, never a guessed rate.
pub struct console::Pl011Node { pub base: u64, pub size: u64, pub clock_hz: Option<u32> }

/// The boot console PL011: the one `chosen.stdout-path` names
/// (path or alias, `:options` ignored) when that is an enabled
/// PL011, else the first enabled one.
pub fn console::stdout_pl011_node(blob: &[u8]) -> Option<console::Pl011Node>;
pub fn console::stdout_pl011(blob: &[u8]) -> Option<u64>;

/// Which UART family the boot console resolved to.
pub enum console::ConsoleKind { Pl011, Bcm2835Aux }
pub struct console::ConsoleNode {
    pub kind: console::ConsoleKind, pub base: u64,
    pub size: u64, pub clock_hz: Option<u32>,
}

/// The boot console UART: the one `chosen.stdout-path` names when
/// that is an enabled PL011 or BCM2835 mini-UART
/// (`brcm,bcm2835-aux-uart`, `reg` window at least the binding's
/// 0x40), else the first enabled PL011. An unnamed mini-UART is
/// never picked, and its `clock_hz` is always `None` (aux clock
/// rate unstated by the tree; firmware baud is preserved).
pub fn console::stdout_console_node(blob: &[u8]) -> Option<console::ConsoleNode>;

/// Every enabled `arm,pl011` in tree order, deduplicated by base,
/// written into `out`; returns how many were written.
pub fn console::pl011_nodes(blob: &[u8], out: &mut [console::Pl011Node]) -> usize;

/// Decode `interrupts-extended`, or legacy `interrupts` when no
/// extended property exists. Extended entries may target different
/// interrupt-controller phandles and therefore different cell widths.
pub fn for_each_interrupt<F>(
    blob: &[u8],
    props: PropIter<'_>,
    inherited_parent: Option<u32>,
    f: F,
) where F: FnMut(u32, &[u32]);

/// Linux `pci_set_of_node` for one PCI function: call `f` with the
/// unique node reached from the host bridge of `domain` (a
/// `device_type = "pci"` node without a PCI ancestor; `linux,pci-domain`
/// must match when present, an untagged bridge is trusted only when it is
/// the only one) through one child per `devfns` hop (`reg` phys.hi bits
/// 8..15, `of_pci_get_devfn`). False, without calling `f`, when zero or
/// several nodes match.
pub fn for_pci_function<F>(blob: &[u8], domain: u16, devfns: &[u8], f: F) -> bool
where F: FnMut(&Path<'_>, PropIter<'_>, Cells);

/// The `index`th phandle of `memory-region`.
pub fn memory_region_phandle(props: PropIter<'_>, index: usize) -> Option<u32>;

/// `of_reserved_mem_region_to_resource`: the static (base, size) `reg`
/// of the `/reserved-memory` child with `phandle`.
pub fn reserved_memory_region(blob: &[u8], phandle: u32) -> Option<(u64, u64)>;

/// `of_irq_parse_raw` for a root-bus function's INTx `pin` (1..=4): the
/// unique host bridge of `domain` (same rules as `for_pci_function`, with
/// `#address-cells = 3`, `#interrupt-cells = 1`) masks the child unit
/// address `<bus << 16 | devfn << 8, 0, 0>` and pin with
/// `interrupt-map-mask` and matches `interrupt-map`; parent
/// `#address-cells` defaults to 0. Only one nexus hop to an
/// `interrupt-controller` parent is resolved; no bridge swizzle.
pub struct IntxRoute { pub parent: u32, pub specifier: [u32; 4], pub cells: usize }
pub fn intx_route(blob: &[u8], domain: u16, bus: u8, devfn: u8, pin: u8) -> Option<IntxRoute>;

/// GIC 3-cell specifier -> (INTID, level): SPI type 0 only, INTID 32+n,
/// flags 1 = edge rising, 4 = level high; other senses refuse.
pub fn gic_spi(route: &IntxRoute) -> Option<(u32, bool)>;

/// `of_dma_is_coherent` before the arch default: the nearest node on the
/// parent chain with `dma-coherent` (tested first) or `dma-noncoherent`
/// wins; `Default` when none does; `Unresolved` when a node names an
/// `interconnects` "dma-mem" DMA parent (not followed; callers treat it as
/// non-coherent).
pub enum DmaCoherenceProp { Coherent, NonCoherent, Default, Unresolved }
pub fn node_dma_coherence(blob: &[u8], path: &[&str]) -> Option<DmaCoherenceProp>;
/// The PCI host bridge of `domain` (rules of `for_pci_function`); PCI
/// functions inherit it (`pci_dma_configure`). `None` without a unique one.
pub fn pci_host_bridge_dma_coherence(blob: &[u8], domain: u16) -> Option<DmaCoherenceProp>;

/// `rmem_dma_setup`: an enabled `/reserved-memory` child, compatible
/// `shared-dma-pool`, static first `reg`, `no-map` (the `CONFIG_ARM` rule,
/// applied everywhere) and not `reusable`.
pub struct SharedDmaPool { pub addr: u64, pub size: u64, pub phandle: Option<u32>, pub default: bool }
pub fn shared_dma_pool(blob: &[u8], phandle: u32) -> Option<SharedDmaPool>;
/// `linux,dma-default`; a redefinition replaces the earlier one.
pub fn default_shared_dma_pool(blob: &[u8]) -> Option<SharedDmaPool>;
/// `of_reserved_mem_device_init` for a PCI function: `memory-region[0]` of
/// its node, if that is a usable `shared-dma-pool`.
pub fn pci_function_dma_pool(blob: &[u8], domain: u16, devfns: &[u8]) -> Option<SharedDmaPool>;

/// Linux `drivers/nvmem/core.c::of_nvmem_cell_get(np, id)` for a consumer
/// node's properties: `id`'s index in `nvmem-cell-names`, that entry of
/// `nvmem-cells` (each target's `#nvmem-cell-cells`, absent = 0; more than
/// one argument is `Invalid`), then the cell's parent, one more hop out of an
/// `nvmem-layout` container. The only registered provider is `rmem.c`: an
/// enabled `/reserved-memory` child compatible `nvmem-rmem` with a static
/// first `reg`, whose cells come only from its `fixed-layout` container
/// (`nvmem_add_cells_from_dt`: `reg = <offset bytes>`, valid `bits` kept,
/// children without `reg` skipped, any malformed sibling fails the whole
/// provider). `NotFound` = `-ENOENT`; `ProviderUnavailable` =
/// `-EPROBE_DEFER` (other providers/layouts, disabled or dynamic regions,
/// unregistered cells). Reading the bytes is the caller's job (`rmem_read`
/// bounds the cell by `size`).
pub enum NvmemError { NotFound, Invalid, ProviderUnavailable }
pub struct RmemCell { pub base: u64, pub size: u64, pub offset: u32, pub bytes: u32, pub bits: Option<(u32, u32)> }
pub fn rmem_cell(blob: &[u8], consumer: PropIter<'_>, id: &str) -> Result<RmemCell, NvmemError>;

/// The `simple-framebuffer` node (Linux
/// `Documentation/devicetree/bindings/display/simple-framebuffer.yaml`,
/// #3681/#5683): selection fails closed because a bootloader-patched
/// node is firmware's word, not proof. `Absent` (no enabled node)
/// lets a consumer use another display source; `Refused` (enabled
/// but incomplete, unpresentable format, bad geometry — whole-pixel
/// stride, pixel-aligned base, window covering `stride * height`,
/// scanout dimension limits — or straddling a `/reserved-memory`
/// carve-out/initrd) registers nothing and must not fall back to
/// allocating a second display. Wholly inside a carve-out or wholly
/// outside one is accepted. The stated window of a geometrically
/// sound node is reserved out of the allocator either way.
pub enum SimpleFbSelection { Absent, Valid(SimpleFbNode),
    Refused { node: Option<SimpleFbNode>, reason: SimpleFbRefusal } }
pub fn simplefb::simple_framebuffer(blob: &[u8]) -> SimpleFbSelection;
pub fn simplefb::simple_framebuffer_reservation(blob: &[u8])
    -> Option<Reservation>;

/// `#[doc(hidden)] pci::tests::{TreeNode, build_tree}`: the synthetic DTB
/// builder used by this crate's and dependent crates' smokes.
```

## 5. Test surface

| smoke                              | asserts                           |
|------------------------------------|-----------------------------------|
| `smoke_fdt_header_round_trip`      | hand-built header decodes         |
| `smoke_fdt_walk_minimal`           | one node + one prop callback fires |
| `smoke_fdt_chosen_bootargs`        | `/chosen.bootargs` extracted as &str |
| `smoke_fdt_chosen_bootargs_long_append_survives` | ~480-byte tooling append (include list + trailing exclude token) survives whole (#960) |
| `smoke_fdt_chosen_bootargs_oversized_clips_at_cap` | bootargs past `BOOTARGS_CAP` clipped to exactly the cap |
| `smoke_fdt_memory_ranges`          | `/memory@N reg` decoded            |
| `smoke_fdt_reservations`           | reserve-map decoded                |
| `smoke_fdt_reserve_map_unterminated_rejected` | unterminated reserve map rejected, not scanned into struct block (#1302) |
| `smoke_fdt_unterminated_node_name_aborts_walk` | node name with no NUL before `struct_end` aborts the walk (#1302) |
| `smoke_fdt_prop_payload_past_struct_end_not_yielded` | property payload past `struct_end` not yielded (#1302) |
| `smoke_fdt_header_rejects_reserve_past_total_and_overlap` | reserve map past `totalsize`, overlapping struct/strings blocks rejected (#1302) |
| `smoke_fdt_reserved_memory_static_ranges` | `/reserved-memory` static range + flags |
| `smoke_fdt_interrupts_extended_multiple_domains` | mixed interrupt domains decoded |
| `smoke_fdt_translate_dma_address` | DMA addresses through `dma-ranges`: absent property, nested windows, outside a window |
| `smoke_fdt_pci_intx_interrupt_map_matches_linux` | QEMU virt slot/pin rotation, mask wrap, domain/pin refusal, nested nexus and level-low refusal |
| `smoke_fdt_dma_coherent_inheritance` | nearest `dma-coherent`/`dma-noncoherent` wins, default, dma-mem unresolved |
| `smoke_fdt_pci_host_bridge_dma_coherence` | PCI inherits the host bridge, domain/ambiguity rules |
| `smoke_fdt_shared_dma_pool_and_memory_region` | pool acceptance, `linux,dma-default` last-wins, function `memory-region` |
| `smoke_fdt_nvmem_rmem_fixed_layout_cells` | named cell through `#nvmem-cell-cells`, rmem region, `bits`, ENOENT/legacy/foreign/disabled/dynamic/other-layout/broken-sibling classification |
| `smoke_fdt_nvmem_cell_with_two_arguments_is_invalid` | `#nvmem-cell-cells = <2>` is `-EINVAL` |
| `smoke_simplefb_panther_selection` | 1080x2400 node in its carve-out valid + reserved; uncarved valid; absent/disabled/garbage absent |
| `smoke_simplefb_refusals_fail_closed` | incomplete/unpresentable/bad-geometry/carve-out-and-initrd-straddle refusals; unpresentable window still reserved |

## 6. Out of scope (v0.1)

- General `phandle` resolution (raw `phandle` bytes are surfaced; the
  consumer does the lookup), except `nvmem-cells` in `rmem_cell`.
- NVMEM providers other than `nvmem-rmem` and layouts other than
  `fixed-layout`.
- Overlay / fixup application.
- Property-encoded-array helpers beyond `(u32_be, …)` decode.
- Dynamic `/reserved-memory` allocation (`size` without `reg`);
  allocation policy belongs to the boot allocator.
