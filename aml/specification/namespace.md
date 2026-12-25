# Namespace identity and driver-selected initialization

<!-- Linux reference: b90c984d615e8ce2af96f5b1411a962d83fed2ad,
     drivers/acpi/acpica/dsobject.c::acpi_ds_build_internal_buffer_obj,
     dspkginit.c::acpi_ds_build_internal_package_obj, exoparg1.c and exresolv.c.
     The Rust implementation and explicit allocation budgets are NARF policy. -->

## 1. Purpose & scope

Preserve firmware namespace identity, bounded parsing and driver-selected device resources.

## 2. Assumptions

Namespace construction uses the existing bounded AML parser.

## 3. Public interface

`AmlNode::processor_id: Option<u8>` retains the ProcID byte of `Processor()`.
It is `None` for other nodes. It is a firmware identifier, not an APIC ID or
logical CPU number. ACPI0007 devices continue to expose identity through `_UID`.

`power_resource_info(path) -> Option<(u8, u16)>` returns the `SystemLevel`
and `ResourceOrder` of a `PowerResource()` declaration (Linux
`acpi_power_resource.system_level` / `.order`); a namespace rebuild clears them.

`prepare_device_names(path) -> Result<(), AmlError>` copies unconditional
scalar or non-method Name/Field references into existing Name objects directly
in the selected device scope. It never executes arbitrary table statements,
conditional Stores, firmware methods or Field destinations. Drivers call it
only for their matched controller before `_STA` and `_CRS`.
`device_status(path) -> Result<u64, AmlError>` evaluates `_STA`; a missing `_STA`
defaults to 0x0f, while evaluation failures propagate.

Named OperationRegion address/length operands are retained without evaluation
while tables load. An explicit Field access resolves the original scoped
operands with a bounded nesting limit and caches only a complete nonzero,
overflow-checked window. IndexField access spans the actual data-register
width and serializes index/data transactions.

Method-local Name and CreateField declarations use the method's own scope;
relative lookups walk lexical parents and do not search unrelated device
suffixes. `ConcatenateResTemplate` validates descriptor boundaries and joins
templates with one EndTag. GPIO interrupt flag bit0 is 0 for level, 1 for edge.
Only literal integer assignments guarded entirely by supported `_OSI` policy
expressions can refine a queried integer Name. This is data resolution, not
a general AML table-execution or platform-initialization facility.

The compatibility evaluator's public `Value` and `Completion` remain owned
snapshots. Internally Buffer/String/Package descriptors are shared objects:
method arguments retain their object identity, while ordinary Local Store
copies aggregate data and explicitly stored RefOf/Index objects remain
references. Index returns a checked reference to its parent descriptor;
Store into a package element replaces that element without implicit type
conversion, and byte destinations consume the low integer byte or first
Buffer/String byte. Nested DerefOf/Index operations use the same descriptors.
The full target is consumed before index/type errors are reported. Strong
package-reference cycles and excessive reference nesting are rejected.

A Name's canonical runtime descriptor belongs to `Namespace`, alongside its
parsed declaration. `find_node`, node snapshots/iteration, HID/CID readers,
BufferField access and evaluation read that descriptor. Name replacement,
method-local redefinition, parser insertion and namespace rebuild/reset
replace or invalidate the matching descriptor; scoped test namespace swaps
carry descriptors with the namespace. An existing Index retains its previous
Package descriptor after a named Package replacement. Named Buffer Store
retains a nonempty destination's length and descriptor, with short sources
zero-filled and long sources truncated; Integer/String sources receive AML
implicit conversion. Public callers receive snapshots, not mutable handles.
No namespace/object lock spans nested evaluation or region I/O.

A CreateXxxField/CreateField source that names a data object binds the field
to that path. Any other source (an Arg, a Local, a method call, DerefOf, a
literal) binds the field to the Buffer descriptor the operand resolves to; an
Integer or String source first converts to a new Buffer. Stores through such a
field reach the Arg/Local, and the caller that passed the buffer, and reads see
later stores to the descriptor (ACPICA `acpi_ds_init_buffer_field`). The field
must fit the buffer, so a zero CreateField length or a field past the end fails
with `OperandValue`. It is a temporary node owned by the creating method frame,
deleted when that method returns or fails. A second caller of a method that
creates objects waits for the first (synchronization.md §3.2); a recursive call
creating the same path fails with `TypeMismatch`, ACPICA's
`AE_ALREADY_EXISTS`. Method-local Names and path-bound fields still persist
across evaluations.

Buffer construction uses `max(declared length, initializer byte count)` and
zero-fills the remaining bytes. Package and VarPackage construction retains
exactly the declared number of slots: excess initializer entries are truncated,
missing entries are `Uninitialized`, distinct from `Integer(0)`. Index/Store can
initialize a missing slot, ObjectType returns type 0, and reading/dereferencing
it fails with `AmlError::UninitializedElement`. `NameValue::Uninitialized`
preserves these slots in namespace snapshots and copied packages; the public
owned `Value` API fails when exporting a still-incomplete package, instead of
inventing element values. Named aggregate declarations are retained for deferred
decoding only after their entire PkgLength fits the enclosing table/scope.
The same construction semantics apply to deferred Name bodies, runtime Names
and literal terms. As a NARF resource policy, each Buffer is limited to 64 KiB
and each Package to 4096 slots; unrepresentable sizes, larger requests and failed
fallible reservations abort with `ExecutionLimit`, never truncate to the budget.

`oregion::read_field_value(path)` returns `Integer` for compatibility Fields
of at most 64 bits and packed little-endian `Buffer` for wider Fields, following
ACPICA `exfield.c`. Wide reads support actual implemented plain/banked memory,
I/O, PCI-config and EC regions, bounded by the declared region/access units and
`MAX_FIELD_VALUE_BYTES` (64 KiB); unsupported wide IndexField/address-space
forms fail. The existing `read_field` scalar API still rejects wider Fields.
Bit extraction works across access-unit boundaries, including an unaligned
64-bit field spanning nine bytes. EC read failures propagate instead of becoming
zero bytes. The separate strict evaluator's admitted Field profile is unchanged.

Mutex/Event/Notify SuperNames use the method's lexical scope. Missing or
malformed names and synchronization failures propagate. `AmlError::ExecutionLimit`
means a resource-bound abort, distinct from a legitimate finite Acquire/Wait
timeout; evaluation must stop before subsequent unprotected firmware accesses.
See [synchronization.md](synchronization.md) for owner and unwind semantics.

`Load` (`0x5B 0x20`) and `LoadTable` (`0x5B 0x1F`) run in statement and value
position (ACPICA `exconfig.c`). `Load` reads its table from a `SystemMemory`
OpRegion (header, then the table's declared length), a Field or a Buffer;
the table needs a header, a length within its source and a zero checksum
(LINUX-GAP: ACPICA only warns on a bad one; NARF refuses it as at boot). An
identical table already loaded is `AmlError::TableLoad`
(`AE_ALREADY_EXISTS`); an identical unloaded one is reused, otherwise the
table is installed. It loads at the root, Ones goes to the target and is
returned. `LoadTable` finds the first root-list table (XSDT order with the
DSDT after the FADT, then installed tables) matching the signature and the
NUL-padded OEM IDs it was given, loads it under `RootPath`, stores
`ParameterData` into `ParameterPath`, and returns Ones, or Zero when nothing
matches; it takes string operands only. A failed parse or parameter store
takes back every object the table added. `table_load::installed_tables()`
lists installed tables in order; `table_load::subscribe(hook)` registers the
install handler and returns the tables installed before it (each install
is reported exactly once). Loads are serialized; new `_Lxx`/`_Exx` methods
get GPE handlers afterwards, and the platform enables their GPEs
(`gpe::set_load_hook`, `gpe::update_all_gpes`). `parse_namespace` marks every table unloaded
before it rebuilds, and installed tables stay installed.

`acpi_scan::acpi_bus_scan()` enumerates the namespace once into the
`struct acpi_device` list Linux's `acpi_bus_scan` + `acpi_bus_scan_fixed`
build: the same depth-first order (predefined root children first), `_DEP`
postponement, power resources added when first referenced, `LNX*` pseudo
IDs, names `<first ID>:%02x` and parents. Each `AcpiDevice` records `_HID`
/ `_CID` / `_CLS` IDs, `_ADR`, `_UID`, `_STA` and status, `_STR`, `_SUN`,
`_HRV`, `_EJ0`, power manageability and resources, and the `_SEG` / `_BBN`
of a PCI root. It runs AML with no lock held; `scanned()`, `device_name()`,
`find_child_device()` (glue.c scoring) and `pci_root()` read the record and
never run AML. `acpi_device_bid(handle)` is `acpi_device_get_busid`'s bus id
(`ACPI` for the root, else the NameSeg less up to two trailing `_`).

`serial_bus` holds what the I2C, SPI and serdev cores share when they
create devices for scanned nodes with `SerialBus` resources:
`enumerated_by_parent()` and `status_present()` (which nodes),
`resolve_resource_source()` (which controller), `irq_from_resources()`,
`AcpiIdentity` (`_HID` / `_CID`, and the `_DSD` `compatible` of a `PRP0001`
device) and the enumerated mark (`set_enumerated()`, `enumerated()`,
`clear_enumerated()`) that keeps a second bus from creating the device
again. In a `SpiSerialBus`, `device_polarity_high` is the descriptor's
`DevicePolarity` bit: set means chip select is active high.
`__test_namespace_scope()` also isolates the recorded scan and the marks.

## 4. Invariants

Namespace loading does not run `_INI` or deferred table statements. The HID
binder explicitly evaluates `_INI` only for a selected present PNP0C50 device
before its resources and HID descriptor register are queried. Unsupported
conditional namespace declarations retain the parser's existing limitations;
this interface does not claim full ACPICA namespace semantics.

Truncated Processor objects do not create namespace nodes. Names and `_UID`
values are not inferred from namespace enumeration order or a CPU name suffix.

## 5. Architecture

The namespace representation is shared across architectures.

## 6. Dependencies

Existing namespace parser and node lookup APIs.

## 7. Stage assignment

Stage 5 CPU power management.

## 8. Open questions

Dynamic processor hot-add and namespace removal retain their existing scope.
