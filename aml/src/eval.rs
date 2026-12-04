// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! AML method evaluator.
//!
//! Walks AML opcode sequences inside a Method body and returns a Value.
//! Implements the subset of ACPI 6.5 §20 needed to evaluate _STA / _PIC /
//! _OSC and common math/logic patterns.

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;

use crate::{AmlError, AmlNode, NameValue, NodeKind, Value};

#[path = "strict.rs"]
pub mod strict;

// ── Opcode constants ─────────────────────────────────────────────────────────

const ZERO_OP: u8 = 0x00;
const ONE_OP: u8 = 0x01;
const BYTE_PREFIX: u8 = 0x0A;
const WORD_PREFIX: u8 = 0x0B;
const DWORD_PREFIX: u8 = 0x0C;
const STRING_PREFIX: u8 = 0x0D;
const QWORD_PREFIX: u8 = 0x0E;
const BUFFER_OP: u8 = 0x11;
const PACKAGE_OP: u8 = 0x12;
const VAR_PACKAGE_OP: u8 = 0x13;
// Audit #8 — reference / index / size opcodes that real DSDT
// _PRT and _DSM bodies routinely use. ACPI 6.5 §20.2.5.4 +
// §19.6.34/.65/.122/.111/.32/.85.
const REF_OF_OP: u8 = 0x71;
const DEREF_OF_OP: u8 = 0x83;
const SIZE_OF_OP: u8 = 0x87;
const INDEX_OP: u8 = 0x88;
const MID_OP: u8 = 0x9E;
const OBJECT_TYPE_OP: u8 = 0x8E;
const MATCH_OP: u8 = 0x89;
#[allow(dead_code)] // TODO(narf): unused — reserved for a not-yet-wired path
const COND_REF_OF_PREFIX: u8 = 0x12; // Extended (0x5B 0x12) — handled in EXT path
const CONTINUE_OP: u8 = 0x9F;
const STORE_OP: u8 = 0x70;
const CONCAT_OP: u8 = 0x73;
const ADD_OP: u8 = 0x72;
const TO_BUFFER_OP: u8 = 0x96;
const TO_DECIMAL_STRING_OP: u8 = 0x97;
const TO_HEX_STRING_OP: u8 = 0x98;
const TO_INTEGER_OP: u8 = 0x99;
const TO_STRING_OP: u8 = 0x9C;
const SUBTRACT_OP: u8 = 0x74;
const INCREMENT_OP: u8 = 0x75;
const DECREMENT_OP: u8 = 0x76;
const MULTIPLY_OP: u8 = 0x77;
const DIVIDE_OP: u8 = 0x78;
const SHIFT_LEFT_OP: u8 = 0x79;
const SHIFT_RIGHT_OP: u8 = 0x7A;
const AND_OP: u8 = 0x7B;
const NAND_OP: u8 = 0x7C;
const OR_OP: u8 = 0x7D;
const NOR_OP: u8 = 0x7E;
const XOR_OP: u8 = 0x7F;
const NOT_OP: u8 = 0x80;
const LAND_OP: u8 = 0x90;
const LOR_OP: u8 = 0x91;
const LNOT_OP: u8 = 0x92;
const LEQUAL_OP: u8 = 0x93;
const LGREATER_OP: u8 = 0x94;
const LLESS_OP: u8 = 0x95;
const IF_OP: u8 = 0xA0;
const ELSE_OP: u8 = 0xA1;
const WHILE_OP: u8 = 0xA2;
const NOOP_OP: u8 = 0xA3;
const RETURN_OP: u8 = 0xA4;
const BREAK_OP: u8 = 0xA5;

const ROOT_CHAR: u8 = b'\\';
const PARENT_PREFIX: u8 = b'^';
const DUAL_NAME_PREFIX: u8 = 0x2E;
const MULTI_NAME_PREFIX: u8 = 0x2F;

const MAX_WHILE_ITERATIONS: u32 = 1_000_000;

// ── Evaluator state ───────────────────────────────────────────────────────────

/// Control-flow signal returned from inner TermList walks.
#[derive(Debug)]
enum Signal {
    /// Normal: keep going.
    None,
    /// `Return(v)` — unwind all the way to `evaluate_method`.
    Return(Value),
    /// `Break` inside a While — exit the loop, not the method.
    Break,
    /// `Continue` inside a While — restart the loop predicate.
    Continue,
}

struct EvalState {
    locals: [Value; 8],
    args: Vec<Value>,
    /// Current method's scope path. Audit #15: ACPI 6.5 §5.3
    /// resolves a relative NameString by trying the current
    /// scope, then each parent up to root. Pre-fix the eval
    /// fell back to a suffix-search across the entire namespace,
    /// which returned the wrong node when two devices defined a
    /// same-named child (`PRTP` etc.). With `scope` populated we
    /// walk parent paths properly.
    scope: alloc::string::String,
    /// Live method-call depth of this frame: 1 for a top-level
    /// `evaluate_method` call, +1 per nested method invocation
    /// (SEC-F1, #1289). Set by `evaluate_method_completion_with_depth`
    /// after construction; the evaluator never mutates it.
    call_depth: u32,
    /// Live structural-nesting depth inside this method frame:
    /// incremented on entry to `eval_term_arg` and to
    /// `walk_term_list`, decremented on exit (SEC-F1, #1289).
    /// Counts expression nesting (`Add(Add(...))`) and
    /// `If`/`While` body nesting alike. A fresh `EvalState` per
    /// method call means the gauge restarts per frame — the
    /// cross-frame budget is `call_depth`.
    nest_depth: u32,
}

impl EvalState {
    fn new(args: &[Value]) -> Self {
        Self::with_scope(args, "\\")
    }

    fn with_scope(args: &[Value], scope: &str) -> Self {
        // Rust doesn't let us `[Value::Integer(0); 8]` (non-Copy), so build
        // the array manually.
        Self {
            locals: [
                Value::Integer(0),
                Value::Integer(0),
                Value::Integer(0),
                Value::Integer(0),
                Value::Integer(0),
                Value::Integer(0),
                Value::Integer(0),
                Value::Integer(0),
            ],
            args: args.to_vec(),
            scope: alloc::string::String::from(scope),
            call_depth: 0,
            nest_depth: 0,
        }
    }

    fn local(&self, idx: usize) -> Value {
        self.locals[idx].clone()
    }
    fn arg(&self, idx: usize) -> Value {
        self.args.get(idx).cloned().unwrap_or(Value::Integer(0))
    }
    fn set_local(&mut self, idx: usize, v: Value) {
        self.locals[idx] = v;
    }
    fn set_arg(&mut self, idx: usize, v: Value) {
        if idx < self.args.len() {
            self.args[idx] = v;
        }
        // Silently ignore out-of-range arg stores.
    }
}

// ── Public API ────────────────────────────────────────────────────────────────

/// A completed method evaluation, distinguishing a method that
/// executed `Return(v)` from one that fell through or had an empty
/// body. Ports the strict evaluator's discipline
/// (`strict::Completion`): `Void` is not `Value(Integer(0))`.
/// Callers that need a value use [`Completion::into_value`], which
/// fails closed with `AmlError::NoReturnValue` for `Void` — the
/// ACPICA strict-mode `AE_AML_NO_RETURN_VALUE` equivalent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Completion {
    /// The method completed without `Return` (empty body or
    /// fall-through). Legitimate for void methods (`_BCM`, `_PTS`,
    /// `_ON`, …); meaningless as an operand value.
    Void,
    /// The method executed `Return(v)`.
    Value(Value),
}

impl Completion {
    /// Extract the returned value, or fail closed when the method
    /// was void. Value-requiring readers (battery `_BST`, thermal
    /// `_TMP`, `_PSR`, `_BQC`, `_PRT`/`_CRS`/`_STA`, WMI query
    /// blocks, `_DSM`) use this so a void method reads as an error
    /// instead of a fabricated zero.
    pub fn into_value(self) -> Result<Value, AmlError> {
        match self {
            Completion::Value(v) => Ok(v),
            Completion::Void => Err(AmlError::NoReturnValue),
        }
    }
}

/// Evaluate an AML method at the given fully-qualified namespace path.
///
/// Fetches the method body from the AML store, sets up evaluator state with
/// the caller-supplied arguments, walks the TermList, and returns the value
/// produced by `Return(...)`.
///
/// A method that completes without `Return` (empty body, or the body
/// falls through) reads as `Value::Integer(0)` here. That is the
/// ACPICA interpreter-slack behaviour, not a silent-zero bug:
/// under slack (the Linux default) a method with no return value
/// implicitly returns zero (`psparse.c`: "if there is no return
/// value we should implicitly return zero (0) as a default
/// value"); only `acpi=strict` raises `AE_AML_NO_RETURN_VALUE`.
/// Void methods (`_BCM`, `_PTS`, `_ON`, WMI `WSxx`, …) are the
/// common shape in real firmware and their callers (`let _`,
/// `set_block`, `power_on_all_devices`, …) depend on `Ok` here,
/// so this wrapper keeps the slack mapping. Callers that need a
/// value must use [`evaluate_method_completion`] and
/// [`Completion::into_value`] instead.
pub fn evaluate_method(path: &str, args: &[Value]) -> Result<Value, AmlError> {
    match evaluate_method_completion(path, args)? {
        Completion::Value(v) => Ok(v),
        Completion::Void => Ok(Value::Integer(0)),
    }
}

/// Evaluate an AML method that must return a value. Strict
/// shorthand for `evaluate_method_completion(path, args)?` +
/// `Completion::into_value()`: a void method fails closed with
/// `AmlError::NoReturnValue` instead of reading as a fabricated
/// `Integer(0)`. This is the entry point for value-requiring
/// readers (`_BST`/`_BIX`, `_TMP`, `_PSR`, `_BQC`,
/// `_PRT`/`_CRS`/`_STA`, WMI query blocks, `_DSM`, `APMF`).
pub fn evaluate_method_value(path: &str, args: &[Value]) -> Result<Value, AmlError> {
    evaluate_method_completion(path, args)?.into_value()
}

/// Evaluate an AML method, distinguishing a `Return(v)` from a
/// void completion. Same walk as [`evaluate_method`], but the
/// strict discipline: a void method is `Ok(Completion::Void)`,
/// never a fabricated `Integer(0)`.
pub fn evaluate_method_completion(path: &str, args: &[Value]) -> Result<Completion, AmlError> {
    evaluate_method_completion_with_depth(path, args, 0)
}

/// Internal entry point carrying the caller's live method-call
/// depth (SEC-F1, #1289). `depth` is the number of method frames
/// already live above this call: 0 for a top-level evaluation,
/// `state.call_depth` for a nested invocation from inside
/// another method's `EvalState`. The public `evaluate_method` /
/// `evaluate_method_completion` keep their signatures — only the
/// two in-evaluator call sites (statement-level and TermArg method
/// invocation) use this.
///
/// The bound is checked before the node lookup and before the
/// per-frame body copy, so a call at the budget allocates
/// nothing and returns `RecursionDepthExceeded` immediately.
/// The predefined `_OSI` shortcut above the check is not a
/// recursion path — it returns a constant without evaluating
/// anything — so it neither consumes depth nor needs it.
fn evaluate_method_completion_with_depth(
    path: &str,
    args: &[Value],
    depth: u32,
) -> Result<Completion, AmlError> {
    // 1a. Predefined methods we handle without consulting the AML
    //     namespace. `_OSI(string)` (ACPI 6.5 §5.7.2) is the
    //     compatibility shim DSDTs gate behaviour on — touchpad
    //     firmware in particular keys on _OSI("Windows 2020") to
    //     enable HID-over-I2C precision-touchpad mode. Without an
    //     answer the namespace's `_OSI` method (if any) returns
    //     None / 0 and the device falls back to a legacy code path
    //     or NotPresent. We claim the same set Linux's
    //     drivers/acpi/osi.c claims by default plus Linux="true"
    //     (which Linux disables but for our bring-up target
    //     compatibility wins over historical caution).
    if path == "\\_OSI" || path.ends_with("._OSI") {
        return Ok(Completion::Value(predefined_osi(args)));
    }
    // SEC-F1 (#1289): numeric call-depth budget. ACPI 6.5 §5.7.5
    // leaves the maximum "implementation defined"; without a cap
    // a self-recursive method (`A` calls `A`) recursed until the
    // stack gave out, bypassing the `While` iteration cap
    // entirely — and each frame also copied the method body, so
    // deep recursion burned heap as well as stack. At most
    // `MAX_METHOD_CALL_DEPTH` method frames are live at once;
    // the next nested call fails closed instead of recursing.
    if depth >= crate::MAX_METHOD_CALL_DEPTH {
        return Err(AmlError::RecursionDepthExceeded);
    }
    // 1. Look up the node.
    let node: AmlNode = crate::find_node(path).ok_or(AmlError::MethodNotFound)?;
    if node.kind != NodeKind::Method {
        return Err(AmlError::MethodNotFound);
    }

    // 2. Pull body bytes from the AML store.
    let (offset, length) = node.method_body;
    if length == 0 {
        return Ok(Completion::Void);
    }
    // SEC-F4 (#1291): cap the allocation to the AML store's actual
    // remaining length at this offset. The `copied < length` check
    // below still rejects a truncated body — it just cannot drive a
    // firmware-sized allocation first.
    let mut body = alloc::vec![0u8; length.min(crate::aml_remaining_len(offset))];
    let copied = crate::copy_aml_bytes(offset, &mut body);
    if copied < length {
        return Err(AmlError::Truncated);
    }

    // 3. Evaluate. Method scope = the path's parent (so
    // relative NameString lookups resolve in the device this
    // method belongs to, walking parents per ACPI §5.3).
    let scope = match path.rfind('.') {
        Some(i) => &path[..i],
        None => "\\",
    };
    let mut state = EvalState::with_scope(args, scope);
    state.call_depth = depth + 1;
    let mut cur = 0usize;
    match walk_term_list(&body, &mut cur, body.len(), &mut state)? {
        Signal::Return(v) => Ok(Completion::Value(v)),
        _ => Ok(Completion::Void),
    }
}

/// Evaluate an ACPI data object in whichever of the two shapes
/// firmware uses for it: a control Method that returns the value,
/// or a `Name` holding it. Fan `_FIF` / `_FPS` (ACPI 6.5 §11.3.1),
/// processor `_PSS`, power-resource `_PR0` and many other data
/// objects are declared as `Name(Package(...))` in most DSDTs and
/// as zero-argument Methods in the rest.
///
/// [`evaluate_method`] alone rejects Name nodes with
/// `MethodNotFound`, and the namespace builder stores a static
/// Package body as `NameValue::Unparsed` (only runtime `Store`s
/// land as live `NameValue::Package`s), so before this helper a
/// caller outside this crate had no way to read a Name-held
/// Package at all. Method nodes delegate to `evaluate_method`;
/// Name nodes convert their stored value, decoding an `Unparsed`
/// body from the AML store (the same path `eval_term_arg` takes
/// when AML code reads the name). `args` are only meaningful for
/// the Method shape and are ignored for Names.
pub fn evaluate_object(path: &str, args: &[Value]) -> Result<Value, AmlError> {
    let node = crate::find_node(path).ok_or(AmlError::MethodNotFound)?;
    match node.kind {
        crate::NodeKind::Method => evaluate_method(path, args),
        crate::NodeKind::Name => match node.value {
            Some(nv) => name_value_to_value(nv),
            None => Err(AmlError::MethodNotFound),
        },
        _ => Err(AmlError::MethodNotFound),
    }
}

/// Resolve a NameString against the current eval scope per ACPI
/// §5.3: try `scope.name`, then walk parents up to root, finally
/// the bare name. Returns the first matching node.
fn resolve_name(name: &str, scope: &str) -> Option<crate::AmlNode> {
    // Fully-qualified (starts with `\`) — skip the walk.
    if name.starts_with('\\') {
        return crate::find_node(name);
    }
    // Strip leading `^` parent indicators from name, popping
    // scope segments per indicator.
    let (parents, remainder) = {
        let mut p = 0usize;
        let bytes = name.as_bytes();
        while p < bytes.len() && bytes[p] == b'^' {
            p += 1;
        }
        (p, &name[p..])
    };
    let mut effective_scope = alloc::string::String::from(scope);
    for _ in 0..parents {
        if let Some(i) = effective_scope.rfind('.') {
            effective_scope.truncate(i);
        } else if effective_scope != "\\" {
            effective_scope = alloc::string::String::from("\\");
        }
    }
    // Try scope.name walking up to root.
    loop {
        let candidate = if effective_scope == "\\" {
            let mut s = alloc::string::String::from("\\");
            s.push_str(remainder);
            s
        } else {
            let mut s = effective_scope.clone();
            s.push('.');
            s.push_str(remainder);
            s
        };
        if let Some(node) = crate::find_node(&candidate) {
            return Some(node);
        }
        if effective_scope == "\\" {
            break;
        }
        if let Some(i) = effective_scope.rfind('.') {
            effective_scope.truncate(i);
        } else {
            effective_scope = alloc::string::String::from("\\");
        }
    }
    // Final fallback: the unqualified-suffix search (matches
    // pre-fix behaviour for tables we already pass).
    crate::find_node_by_suffix(name)
}

/// Find the EC device (`_HID == "PNP0C09"`), evaluate its
/// `_CRS`, extract the two FixedIo / Io descriptors that name
/// the data + status/cmd ports, and stash them in
/// `oregion::EC_PORTS` so subsequent EC OpRegion field accesses
/// can drive the firmware command/data port handshake.
///
/// Spec: ACPI 6.5 §12. ASL convention is data port FIRST in
/// _CRS, then status/cmd port second.
pub fn discover_ec_ports() {
    let ec = match crate::find_device_by_hid("PNP0C09") {
        Some(n) => n,
        None => return,
    };
    let items = match crate::prt_crs::evaluate_crs_for(&ec.path) {
        Ok(v) => v,
        Err(_) => return,
    };
    let mut ports: alloc::vec::Vec<u16> = alloc::vec::Vec::new();
    for item in items {
        match item {
            crate::resource::ResourceItem::FixedIo { base, .. } => ports.push(base),
            crate::resource::ResourceItem::Io { min, .. } => ports.push(min),
            _ => {}
        }
        if ports.len() == 2 {
            break;
        }
    }
    if ports.len() == 2 {
        crate::oregion::set_ec_ports(ports[0], ports[1]);
    }
}

/// Walk every device with `_PR0` and drive each named
/// PowerResource's `_ON` method (audit #19). Per ACPI 6.5 §7.3
/// the OS must transition every PowerResource a device depends
/// on to the ON state before evaluating that device's `_CRS` /
/// using its hardware. Skip devices whose `_STA` says they're
/// already powered. Best-effort — missing methods return
/// MethodNotFound and we move on.
pub fn power_on_all_devices() {
    use alloc::string::String;
    let mut work: alloc::vec::Vec<String> = alloc::vec::Vec::new();
    crate::for_each_device(|node| {
        let mut pr0 = node.path.clone();
        pr0.push_str("._PR0");
        if crate::find_node(&pr0).is_some() {
            work.push(pr0);
        }
    });
    for pr0_path in work {
        // _PR0 returns a Package of NameStrings (PowerResources
        // we depend on). Some firmware emits it as a Method,
        // others as a Name(_PR0, Package(...)). evaluate_method
        // alone rejects the Name shape with MethodNotFound (it
        // requires a Method node), which silently skipped every
        // Name-form _PR0 device (issue #1178). evaluate_object
        // reads both shapes: Method delegates to evaluate_method,
        // Name decodes the stored Package.
        let pkg = match evaluate_object(&pr0_path, &[]) {
            Ok(crate::Value::Package(p)) => p,
            _ => continue,
        };
        for pr_ref in pkg {
            // Each entry should resolve to a PowerResource
            // node's path. We accept Integer (path-via-int is
            // non-standard but real firmware uses it
            // occasionally) by skipping; only Strings are
            // honoured here.
            let pr_path = match pr_ref {
                crate::Value::String(s) => s,
                _ => continue,
            };
            // Build full path for the _ON method.
            let mut on = pr_path;
            on.push_str("._ON");
            let _ = evaluate_method(&on, &[]);
        }
    }
}

/// Walk every registered OpRegion and call its parent device's
/// `_REG(RegionSpace, Connect)` method (audit #18). Per ACPI 6.5
/// §6.5.4 the OS must call `_REG(space, 1)` on every device that
/// owns an OpRegion in `space` BEFORE any field of that region
/// is read; some EC and GenericSerialBus drivers refuse to
/// operate until this notification has happened. Idempotent — a
/// second call signals "still connected" and is a no-op for
/// devices that don't implement _REG.
pub fn notify_reg_handlers() {
    use alloc::string::String;
    let mut work: alloc::vec::Vec<(String, u64)> = alloc::vec::Vec::new();
    crate::oregion::for_each_region(|r| {
        // Region path looks like `\\_SB.PCI0.LPCB.EC0.RAM` —
        // the parent device path is everything up to the last
        // dot.
        let device_path = match r.path.rfind('.') {
            Some(i) => &r.path[..i],
            None => return,
        };
        let space_id = match r.space {
            crate::oregion::RegionSpace::SystemMemory => 0,
            crate::oregion::RegionSpace::SystemIO => 1,
            crate::oregion::RegionSpace::PciConfig => 2,
            crate::oregion::RegionSpace::EmbeddedCtl => 3,
            crate::oregion::RegionSpace::SmBus => 4,
            crate::oregion::RegionSpace::SystemCmos => 5,
            crate::oregion::RegionSpace::PciBarTarget => 6,
            crate::oregion::RegionSpace::Ipmi => 7,
            crate::oregion::RegionSpace::GeneralPurposeIO => 8,
            crate::oregion::RegionSpace::GenericSerialBus => 9,
            crate::oregion::RegionSpace::Pcc => 10,
            crate::oregion::RegionSpace::Other(n) => n as u64,
        };
        let mut method_path = String::from(device_path);
        method_path.push_str("._REG");
        work.push((method_path, space_id));
    });
    for (path, space) in work {
        let _ = evaluate_method(&path, &[Value::Integer(space), Value::Integer(1)]);
    }
}

/// `_OSI(string)` predefined method (ACPI 6.5 §5.7.2). Returns
/// `Ones` (u64::MAX) when we claim to support the indicated OS /
/// extension, `Zero` otherwise.
///
/// Coverage matches Linux's `acpi_osi_handler` defaults, plus we
/// claim "Linux" = true. The Renoir-touchpad-relevant ones are
/// "Windows 2015"+ (precision-touchpad capable) and "Linux"
/// (some ASUS firmware exposes the proper HID descriptor only
/// when this is true).
fn predefined_osi(args: &[Value]) -> Value {
    const TRUE: Value = Value::Integer(u64::MAX);
    const FALSE: Value = Value::Integer(0);
    let s = match args.first() {
        Some(Value::String(s)) => s.as_str(),
        _ => return FALSE,
    };
    // ACPI 5.0+ explicitly-supported strings. Add new "Windows
    // YYYY" entries here as new firmware needs them.
    matches!(
        s,
        "Windows 2000"
            | "Windows 2001"
            | "Windows 2001 SP1"
            | "Windows 2001.1"
            | "Windows 2001 SP2"
            | "Windows 2001.1 SP1"
            | "Windows 2006"
            | "Windows 2006 SP1"
            | "Windows 2006 SP2"
            | "Windows 2006.1"
            | "Windows 2009"
            | "Windows 2012"
            | "Windows 2013"
            | "Windows 2015"
            | "Windows 2016"
            | "Windows 2017"
            | "Windows 2017.2"
            | "Windows 2018"
            | "Windows 2018.2"
            | "Windows 2019"
            | "Windows 2020"
            | "Windows 2020.2"
            | "Windows 2021"
            | "Windows 2022"
            | "Linux"
            | "Module Device"
            | "Processor Device"
            | "3.0 Thermal Model"
            | "3.0 _SCP Extensions"
            | "Extended Address Space Descriptor"
            | "Processor Aggregator Device"
    )
    .then(|| TRUE)
    .unwrap_or(FALSE)
}

/// Evaluate `<device_path>._DSM(uuid, revision, function, args)`.
///
/// `_DSM` is the standard ACPI extension hook for vendor-specific
/// device methods (HID-over-I2C descriptor register discovery, NVMe
/// admin pass-through, USB-C connector class, etc.). The signature
/// is fixed (ACPI 6.5 §9.1.1):
///   - Arg0: Buffer (16-byte mixed-endian Microsoft GUID).
///   - Arg1: Integer (revision number; func 0 returns the supported-
///     function bitmap for this revision).
///   - Arg2: Integer (function index; 0 = "what do you support").
///   - Arg3: Package (function-specific args; empty Package for
///     functions that take no parameters, like the HID-over-I2C
///     descriptor lookup).
///
/// Returns `Err(MethodNotFound)` if the device has no `_DSM`. Caller
/// decides what to do with `Value::Buffer(vec![0])` returns (the
/// AML idiom for "function not implemented").
///
/// A `_DSM` always returns a value per spec (Buffer / Integer /
/// Package), so a void `_DSM` fails closed with
/// `AmlError::NoReturnValue` instead of reading as a fabricated
/// `Integer(0)`.
pub fn evaluate_dsm(
    device_path: &str,
    uuid: [u8; 16],
    revision: u64,
    function: u64,
    args: Value,
) -> Result<Value, AmlError> {
    let method = if device_path.ends_with('.') {
        let mut s = String::from(device_path);
        s.push_str("_DSM");
        s
    } else {
        let mut s = String::from(device_path);
        s.push('.');
        s.push_str("_DSM");
        s
    };
    let args = [
        Value::Buffer(uuid.to_vec()),
        Value::Integer(revision),
        Value::Integer(function),
        args,
    ];
    evaluate_method_value(&method, &args)
}

/// Decode a single AML term-arg from a byte slice as a `Value`.
///
/// This is the stateless variant of the inner `eval_term_arg`
/// loop — useful for decoding `Name(X, Package(...))` bodies that
/// the namespace builder stores as `NameValue::Unparsed{offset,
/// length}`. There are no Locals / Args, so any opcode that needs
/// per-frame state (Local0..Local7, Arg0..Arg6) returns
/// `Value::Integer(0)`.
pub fn decode_value(bytes: &[u8]) -> Result<Value, AmlError> {
    let mut state = EvalState::new(&[]);
    let mut cur = 0usize;
    eval_term_arg(bytes, &mut cur, &mut state)
}

/// Advance `cur` past exactly one TermArg in `bytes`. Discards
/// the produced value. Used by the namespace builder to step
/// past `If`/`While` predicates so the body's term-list can be
/// walked at the parent scope.
///
/// Same eval state caveats as `decode_value` — opcodes that
/// reference Locals/Args or call methods may not advance
/// correctly. For namespace-build time we only care about the
/// `_OSI(...)` / `LEqual(_OSI, ...)` shapes that real DSDTs use
/// in conditional predicates; both decode cleanly here because
/// `_OSI` is a method call against a stub the eval treats as
/// "returns Ones" (its real implementation lives outside this
/// crate, but the cursor advances regardless of the value).
pub fn skip_term_arg(bytes: &[u8], cur: &mut usize) -> Result<(), AmlError> {
    let mut state = EvalState::new(&[]);
    eval_term_arg(bytes, cur, &mut state).map(|_| ())
}

// ── Core walker ──────────────────────────────────────────────────────────────

/// Walk a TermList bounded by `end` (exclusive index into `buf`).
/// Returns when we hit `end`, `ReturnOp`, `BreakOp`, or `ContinueOp`.
///
/// Enforces the in-method nesting budget (SEC-F1, #1289) together
/// with `eval_term_arg`: `If`/`While` bodies recurse into
/// `walk_term_list`, so a method body of arbitrarily nested `If`s
/// would otherwise recurse arbitrarily deep without ever touching
/// the TermArg gauge. Same gauge, same cap.
fn walk_term_list(
    buf: &[u8],
    cur: &mut usize,
    end: usize,
    state: &mut EvalState,
) -> Result<Signal, AmlError> {
    if state.nest_depth >= crate::MAX_EVAL_NESTING {
        return Err(AmlError::RecursionDepthExceeded);
    }
    state.nest_depth += 1;
    let result = walk_term_list_inner(buf, cur, end, state);
    state.nest_depth -= 1;
    result
}

fn walk_term_list_inner(
    buf: &[u8],
    cur: &mut usize,
    end: usize,
    state: &mut EvalState,
) -> Result<Signal, AmlError> {
    while *cur < end {
        let sig = eval_term(buf, cur, end, state)?;
        match sig {
            Signal::None => {}
            other => return Ok(other),
        }
    }
    Ok(Signal::None)
}

/// Evaluate the next single TermObj at `*cur`, advancing the cursor.
fn eval_term(
    buf: &[u8],
    cur: &mut usize,
    end: usize,
    state: &mut EvalState,
) -> Result<Signal, AmlError> {
    let op = next_u8(buf, cur)?;
    match op {
        // ── Constants ──────────────────────────────────────────────────────
        ZERO_OP | ONE_OP | 0xFF /* ONES_OP */ => {
            // These are TermArgs consumed as stand-alone statements —
            // the value is discarded.
            *cur -= 1;
            eval_term_arg(buf, cur, state)?;
        }
        BYTE_PREFIX | WORD_PREFIX | DWORD_PREFIX | QWORD_PREFIX | STRING_PREFIX => {
            *cur -= 1;
            eval_term_arg(buf, cur, state)?;
        }

        // ── Locals / Args as statements (value discarded) ──────────────────
        0x60..=0x67 => { /* Local0..7 read, discard */ }
        0x68..=0x6E => { /* Arg0..6 read, discard */ }

        // ── NoopOp ────────────────────────────────────────────────────────
        NOOP_OP => {}

        // ── ReturnOp ──────────────────────────────────────────────────────
        RETURN_OP => {
            let v = eval_term_arg(buf, cur, state)?;
            return Ok(Signal::Return(v));
        }

        // ── BreakOp / ContinueOp ──────────────────────────────────────────
        BREAK_OP    => return Ok(Signal::Break),
        CONTINUE_OP => return Ok(Signal::Continue),

        // ── StoreOp ───────────────────────────────────────────────────────
        STORE_OP => {
            let src = eval_term_arg(buf, cur, state)?;
            write_target(buf, cur, src, state)?;
        }

        // ── Math: binary (op, TermArg, TermArg, Target) ───────────────────
        ADD_OP => {
            let a = eval_term_arg(buf, cur, state)?.as_integer();
            let b = eval_term_arg(buf, cur, state)?.as_integer();
            let r = Value::Integer(a.wrapping_add(b));
            write_target(buf, cur, r, state)?;
        }
        SUBTRACT_OP => {
            let a = eval_term_arg(buf, cur, state)?.as_integer();
            let b = eval_term_arg(buf, cur, state)?.as_integer();
            let r = Value::Integer(a.wrapping_sub(b));
            write_target(buf, cur, r, state)?;
        }
        MULTIPLY_OP => {
            let a = eval_term_arg(buf, cur, state)?.as_integer();
            let b = eval_term_arg(buf, cur, state)?.as_integer();
            let r = Value::Integer(a.wrapping_mul(b));
            write_target(buf, cur, r, state)?;
        }
        DIVIDE_OP => {
            let a = eval_term_arg(buf, cur, state)?.as_integer();
            let b = eval_term_arg(buf, cur, state)?.as_integer();
            // Remainder target.
            let rem = if b == 0 { 0 } else { a % b };
            let quot = if b == 0 { 0 } else { a / b };
            // Consume & write remainder target (often NullName).
            write_target(buf, cur, Value::Integer(rem), state)?;
            // Quotient target.
            write_target(buf, cur, Value::Integer(quot), state)?;
        }
        SHIFT_LEFT_OP => {
            let a = eval_term_arg(buf, cur, state)?.as_integer();
            let b = eval_term_arg(buf, cur, state)?.as_integer();
            let r = if b >= 64 { 0 } else { a << b };
            write_target(buf, cur, Value::Integer(r), state)?;
        }
        SHIFT_RIGHT_OP => {
            let a = eval_term_arg(buf, cur, state)?.as_integer();
            let b = eval_term_arg(buf, cur, state)?.as_integer();
            let r = if b >= 64 { 0 } else { a >> b };
            write_target(buf, cur, Value::Integer(r), state)?;
        }
        AND_OP => {
            let a = eval_term_arg(buf, cur, state)?.as_integer();
            let b = eval_term_arg(buf, cur, state)?.as_integer();
            write_target(buf, cur, Value::Integer(a & b), state)?;
        }
        NAND_OP => {
            let a = eval_term_arg(buf, cur, state)?.as_integer();
            let b = eval_term_arg(buf, cur, state)?.as_integer();
            write_target(buf, cur, Value::Integer(!(a & b)), state)?;
        }
        OR_OP => {
            let a = eval_term_arg(buf, cur, state)?.as_integer();
            let b = eval_term_arg(buf, cur, state)?.as_integer();
            write_target(buf, cur, Value::Integer(a | b), state)?;
        }
        NOR_OP => {
            let a = eval_term_arg(buf, cur, state)?.as_integer();
            let b = eval_term_arg(buf, cur, state)?.as_integer();
            write_target(buf, cur, Value::Integer(!(a | b)), state)?;
        }
        XOR_OP => {
            let a = eval_term_arg(buf, cur, state)?.as_integer();
            let b = eval_term_arg(buf, cur, state)?.as_integer();
            write_target(buf, cur, Value::Integer(a ^ b), state)?;
        }

        // ── Math: unary (op, SuperName → read-modify-write) ───────────────
        INCREMENT_OP => {
            let (old, name) = read_super_name_value(buf, cur, state)?;
            let r = Value::Integer(old.as_integer().wrapping_add(1));
            write_super_name_back(name, r, state);
        }
        DECREMENT_OP => {
            let (old, name) = read_super_name_value(buf, cur, state)?;
            let r = Value::Integer(old.as_integer().wrapping_sub(1));
            write_super_name_back(name, r, state);
        }
        NOT_OP => {
            let a = eval_term_arg(buf, cur, state)?.as_integer();
            write_target(buf, cur, Value::Integer(!a), state)?;
        }

        // ── Conversion opcodes (audit #8) — operand TermArg, target ───
        TO_BUFFER_OP => {
            let src = eval_term_arg(buf, cur, state)?;
            write_target(buf, cur, to_buffer(&src), state)?;
        }
        TO_INTEGER_OP => {
            let src = eval_term_arg(buf, cur, state)?;
            write_target(buf, cur, to_integer(&src), state)?;
        }
        TO_DECIMAL_STRING_OP => {
            let src = eval_term_arg(buf, cur, state)?;
            write_target(buf, cur, to_decimal_string(&src), state)?;
        }
        TO_HEX_STRING_OP => {
            let src = eval_term_arg(buf, cur, state)?;
            write_target(buf, cur, to_hex_string(&src), state)?;
        }
        TO_STRING_OP => {
            // ToString(Buffer, Length, Target). Length is a TermArg
            // — `Ones` (u64::MAX) means "until NUL or end of buffer".
            let src = eval_term_arg(buf, cur, state)?;
            let len = eval_term_arg(buf, cur, state)?.as_integer();
            write_target(buf, cur, to_string(&src, len), state)?;
        }
        CONCAT_OP => {
            // Concatenate(Source1, Source2, Target).
            let a = eval_term_arg(buf, cur, state)?;
            let b = eval_term_arg(buf, cur, state)?;
            write_target(buf, cur, concatenate(&a, &b), state)?;
        }

        // ── Logic (no target, result is the value itself) ─────────────────
        LAND_OP => {
            let a = eval_term_arg(buf, cur, state)?.as_integer();
            let b = eval_term_arg(buf, cur, state)?.as_integer();
            // Return value — discard at statement level.
            let _ = Value::Integer(if a != 0 && b != 0 { 1 } else { 0 });
        }
        LOR_OP => {
            let a = eval_term_arg(buf, cur, state)?.as_integer();
            let b = eval_term_arg(buf, cur, state)?.as_integer();
            let _ = Value::Integer(if a != 0 || b != 0 { 1 } else { 0 });
        }
        LNOT_OP => {
            let a = eval_term_arg(buf, cur, state)?.as_integer();
            let _ = Value::Integer(if a == 0 { 1 } else { 0 });
        }
        LEQUAL_OP => {
            let a = eval_term_arg(buf, cur, state)?.as_integer();
            let b = eval_term_arg(buf, cur, state)?.as_integer();
            let _ = Value::Integer(if a == b { 1 } else { 0 });
        }
        LGREATER_OP => {
            let a = eval_term_arg(buf, cur, state)?.as_integer();
            let b = eval_term_arg(buf, cur, state)?.as_integer();
            let _ = Value::Integer(if a > b { 1 } else { 0 });
        }
        LLESS_OP => {
            let a = eval_term_arg(buf, cur, state)?.as_integer();
            let b = eval_term_arg(buf, cur, state)?.as_integer();
            let _ = Value::Integer(if a < b { 1 } else { 0 });
        }

        // ── Buffer / Package ───────────────────────────────────────────────
        BUFFER_OP => {
            *cur -= 1;
            eval_term_arg(buf, cur, state)?;
        }
        PACKAGE_OP => {
            *cur -= 1;
            eval_term_arg(buf, cur, state)?;
        }

        // ── IfOp ──────────────────────────────────────────────────────────
        IF_OP => {
            let pkg_start = *cur;
            let pkg_len   = read_pkg_length(buf, cur)?;
            let pkg_end   = pkg_start + pkg_len;
            if pkg_end > end { return Err(AmlError::OutOfPkg); }

            let pred = eval_term_arg(buf, cur, state)?.as_integer();
            if pred != 0 {
                // Execute the If body.
                let sig = walk_term_list(buf, cur, pkg_end, state)?;
                *cur = pkg_end;
                // Skip an Else block if present.
                if *cur < end && *cur < buf.len() && buf[*cur] == ELSE_OP {
                    *cur += 1;
                    let else_start = *cur;
                    let else_len   = read_pkg_length(buf, cur)?;
                    *cur = else_start + else_len;
                }
                match sig {
                    Signal::None => {}
                    other => return Ok(other),
                }
            } else {
                // Skip If body.
                *cur = pkg_end;
                // Execute Else body if present.
                if *cur < end && *cur < buf.len() && buf[*cur] == ELSE_OP {
                    *cur += 1;
                    let else_start = *cur;
                    let else_len   = read_pkg_length(buf, cur)?;
                    let else_end   = else_start + else_len;
                    let sig = walk_term_list(buf, cur, else_end, state)?;
                    *cur = else_end;
                    match sig {
                        Signal::None => {}
                        other => return Ok(other),
                    }
                }
            }
        }

        // ── WhileOp ───────────────────────────────────────────────────────
        WHILE_OP => {
            let pkg_start = *cur;
            let pkg_len   = read_pkg_length(buf, cur)?;
            let pkg_end   = pkg_start + pkg_len;
            if pkg_end > end { return Err(AmlError::OutOfPkg); }

            // Remember where the predicate starts (just after PkgLength).
            let pred_start = *cur;
            let mut iters: u32 = 0;
            loop {
                if iters >= MAX_WHILE_ITERATIONS {
                    // Refuse infinite loop — break out.
                    break;
                }
                iters += 1;

                // Re-evaluate predicate each iteration.
                *cur = pred_start;
                let pred = eval_term_arg(buf, cur, state)?.as_integer();
                if pred == 0 { break; }

                // Walk body.
                let sig = walk_term_list(buf, cur, pkg_end, state)?;
                match sig {
                    Signal::None => {}
                    Signal::Continue => {
                        // Restart predicate evaluation — the outer loop
                        // will reset *cur = pred_start at the top.
                        continue;
                    }
                    Signal::Break => break,
                    Signal::Return(v) => {
                        *cur = pkg_end;
                        return Ok(Signal::Return(v));
                    }
                }
            }
            *cur = pkg_end;
        }

        // ── NotifyOp (0x86): SuperName TermArg ────────────────────────────
        0x86 => {
            let target = read_name_string(buf, cur, "\\")?;
            let value  = eval_term_arg(buf, cur, state)?.as_integer();
            crate::sync::dispatch_notify(&target, value);
        }

        // ── Extended opcodes (0x5B prefix) ────────────────────────────────
        0x5B => {
            let ext = next_u8(buf, cur)?;
            match ext {
                // CondRefOf: 0x5B 0x12 NameString Target.
                // Returns Ones if the name resolves, Zero
                // otherwise; stores the "reference" (we model
                // refs as values, so the looked-up value) into
                // Target. ACPI 6.5 §19.6.31.
                0x12 => {
                    // `read_name_string` roots every name at `\`; a
                    // relative name must instead go through the
                    // ACPI 6.5 §5.3 upward scope search, so strip
                    // that root back off before resolving — the
                    // same shape as `write_target`'s Store-target
                    // fix. Otherwise a relative name resolves only
                    // at root and a scope-local node is missed.
                    let relative = !matches!(
                        buf.get(*cur).copied().unwrap_or(0),
                        ROOT_CHAR | PARENT_PREFIX
                    );
                    let name = read_name_string(buf, cur, "\\")?;
                    let lookup = if relative {
                        name.strip_prefix('\\').unwrap_or(&name)
                    } else {
                        name.as_str()
                    };
                    let value = match resolve_name(lookup, &state.scope) {
                        Some(_n) => {
                            // Could materialise the node's value
                            // here; for now write 0 to the target
                            // and Continue — the existence return
                            // is what matters at statement level.
                            Value::Integer(0)
                        }
                        None => Value::Integer(0),
                    };
                    let _ = value;
                    // Skip the Target by parsing it as a write
                    // destination. We don't have a value to
                    // write meaningfully, so use a no-op write.
                    let _ = write_target(buf, cur, Value::Integer(0), state);
                }
                // CreateField (variable-width): 0x5B 0x13
                // SourceBuf BitIndex NumBits NameString.
                0x13 => {
                    let src_path = match buf[*cur..].first() {
                        Some(b) if is_name_lead(*b) => Some(read_name_string(buf, cur, "\\")?),
                        _ => {
                            let _ = eval_term_arg(buf, cur, state)?;
                            None
                        }
                    };
                    let bit_idx = eval_term_arg(buf, cur, state)?.as_integer();
                    let bit_len = eval_term_arg(buf, cur, state)?.as_integer();
                    let name = read_name_string(buf, cur, "\\")?;
                    if let Some(src) = src_path {
                        crate::register_buffer_field(&name, &src, bit_idx, bit_len);
                    }
                }
                // StallOp: 0x5B 0x21  TermArg(microseconds)
                0x21 => {
                    let us = eval_term_arg(buf, cur, state)?.as_integer();
                    // SEC-F6 (#1301): over-cap Stall aborts the
                    // method (ACPICA AE_AML_OPERAND_VALUE).
                    crate::sync::stall(us)?;
                }
                // SleepOp: 0x5B 0x22  TermArg(milliseconds)
                0x22 => {
                    let ms = eval_term_arg(buf, cur, state)?.as_integer();
                    crate::sync::sleep(ms);
                }
                // AcquireOp: 0x5B 0x23  SuperName  u16-timeout
                0x23 => {
                    let name = read_name_string(buf, cur, "\\")?;
                    let lo   = next_u8(buf, cur)? as u16;
                    let hi   = next_u8(buf, cur)? as u16;
                    let timeout = lo | (hi << 8);
                    // Result (0=acquired, 1=timeout) is discarded at
                    // statement level.
                    let _ = crate::sync::acquire(&name, timeout);
                }
                // SignalOp: 0x5B 0x24  SuperName
                0x24 => {
                    let name = read_name_string(buf, cur, "\\")?;
                    let _ = crate::sync::signal(&name);
                }
                // WaitOp: 0x5B 0x25  SuperName  TermArg(timeout)
                0x25 => {
                    let name    = read_name_string(buf, cur, "\\")?;
                    let timeout = eval_term_arg(buf, cur, state)?.as_integer();
                    // Result discarded at statement level.
                    let _ = crate::sync::wait(&name, timeout as u16);
                }
                // ResetOp: 0x5B 0x26  SuperName
                0x26 => {
                    let name = read_name_string(buf, cur, "\\")?;
                    let _ = crate::sync::reset(&name);
                }
                // ReleaseOp: 0x5B 0x27  SuperName
                0x27 => {
                    let name = read_name_string(buf, cur, "\\")?;
                    let _ = crate::sync::release(&name);
                }
                // FatalOp: 0x5B 0x32  u8-type  u32-code  TermArg
                0x32 => {
                    let _ftype = next_u8(buf, cur)?;
                    // 4-byte code (little-endian).
                    let mut code = 0u32;
                    for i in 0..4u32 {
                        code |= (next_u8(buf, cur)? as u32) << (i * 8);
                    }
                    let _arg = eval_term_arg(buf, cur, state)?.as_integer();
                    // Log and continue — don't halt.
                    let _ = code;
                }
                // Unknown extended op — skip (best-effort).
                _ => {}
            }
        }

        // ── NameString as statement (method call or name access) ──────────
        b if is_name_lead(b) => {
            // Put byte back so read_name_string can consume it.
            *cur -= 1;
            // `read_name_string` roots every name at `\`; strip
            // that root back off a relative name so it goes
            // through the ACPI 6.5 §5.3 upward scope search
            // (same shape as `write_target`'s Store-target fix).
            // Otherwise a relative method call is silently
            // dropped: it resolves only at root and never
            // matches a scope-local Method node.
            let relative = !matches!(
                buf.get(*cur).copied().unwrap_or(0),
                ROOT_CHAR | PARENT_PREFIX
            );
            let name = read_name_string(buf, cur, "\\")?;
            let lookup = if relative {
                name.strip_prefix('\\').unwrap_or(&name)
            } else {
                name.as_str()
            };
            // Method invocation as statement (audit #1). Even
            // though the value is discarded at statement level we
            // MUST advance the cursor past the right number of
            // TermArg bytes; otherwise subsequent decoding goes
            // off the rails. Falls through silently for non-
            // Method names.
            if let Some(node) = resolve_name(lookup, &state.scope) {
                if node.kind == crate::NodeKind::Method {
                    let argc = (node.method_flags & 0x07) as usize;
                    let mut args: alloc::vec::Vec<Value> =
                        alloc::vec::Vec::with_capacity(argc);
                    for _ in 0..argc {
                        args.push(eval_term_arg(buf, cur, state)?);
                    }
                    // SEC-F1 (#1289): nested calls carry the
                    // caller's live depth so the method-call
                    // budget spans the whole chain. The silent-zero
                    // sweep propagates every nested-call failure
                    // (a missing or failing callee aborts the
                    // caller — ACPICA fails the method on a nested
                    // error, it does not continue on a fabricated
                    // value); a void callee is still success here,
                    // because the statement discards the value and
                    // `Completion::Void` is `Ok`.
                    evaluate_method_completion_with_depth(
                        &node.path,
                        &args,
                        state.call_depth,
                    )?;
                }
            }
        }

        // CreateXxxField — buffer field declarations (audit #9).
        // SourceBuf is grammatically a TermArg but in practice
        // it's almost always a NameString naming the source
        // Buffer (`Name(BUFR, Buffer() {...})` then
        // `CreateWordField(BUFR, 8, IRQF)` etc.). Snoop at the
        // first byte: if it's a name lead, read it as a path
        // and register a BufferField; otherwise consume the
        // TermArg + the index + name and skip registration.
        0x8D | 0x8C | 0x8B | 0x8A | 0x8F => {
            let (kind_bits_per_unit, _name) = match buf[*cur..].first() {
                Some(b) if is_name_lead(*b) => {
                    let src = read_name_string(buf, cur, "\\")?;
                    (Some(src), false)
                }
                _ => {
                    let _ = eval_term_arg(buf, cur, state)?;
                    (None, true)
                }
            };
            let idx = eval_term_arg(buf, cur, state)?.as_integer();
            let name = read_name_string(buf, cur, "\\")?;
            if let Some(src) = kind_bits_per_unit {
                let (bit_offset, bit_length) = match op {
                    0x8D => (idx, 1),         // CreateBitField
                    0x8C => (idx * 8, 8),     // CreateByteField
                    0x8B => (idx * 8, 16),    // CreateWordField
                    0x8A => (idx * 8, 32),    // CreateDWordField
                    0x8F => (idx * 8, 64),    // CreateQWordField
                    _ => unreachable!(),
                };
                crate::register_buffer_field(&name, &src, bit_offset, bit_length);
            }
        }
        // (CreateField is extended 0x5B 0x13, handled in the EXT
        // branch above. The bare 0x13 at statement level isn't
        // generally emitted as a standalone TermObj.)

        // ── Unknown: skip one byte ─────────────────────────────────────────
        _ => {
            // Best-effort: skip unrecognized opcodes.
        }
    }
    Ok(Signal::None)
}

/// Evaluate the next TermArg at `*cur`, returning its Value.
/// This is the recursive descent entry — it handles any opcode that
/// produces a value.
/// Evaluate one TermArg, enforcing the in-method nesting budget
/// (SEC-F1, #1289). `state.nest_depth` counts live
/// `eval_term_arg` / `walk_term_list` frames in this method; the
/// gauge is per-frame (a fresh `EvalState` per method call), so
/// sequential TermArgs each run at depth 1 while truly nested
/// ones accumulate. Exhaustion fails closed with
/// `RecursionDepthExceeded` — the caller must not substitute a
/// default value.
fn eval_term_arg(buf: &[u8], cur: &mut usize, state: &mut EvalState) -> Result<Value, AmlError> {
    if state.nest_depth >= crate::MAX_EVAL_NESTING {
        return Err(AmlError::RecursionDepthExceeded);
    }
    state.nest_depth += 1;
    let result = eval_term_arg_inner(buf, cur, state);
    state.nest_depth -= 1;
    result
}

fn eval_term_arg_inner(
    buf: &[u8],
    cur: &mut usize,
    state: &mut EvalState,
) -> Result<Value, AmlError> {
    let op = next_u8(buf, cur)?;
    let v = match op {
        // Constants
        ZERO_OP => Value::Integer(0),
        ONE_OP => Value::Integer(1),
        0xFF => Value::Integer(u64::MAX), // OnesOp

        BYTE_PREFIX => {
            let b = next_u8(buf, cur)?;
            Value::Integer(b as u64)
        }
        WORD_PREFIX => {
            let lo = next_u8(buf, cur)? as u64;
            let hi = next_u8(buf, cur)? as u64;
            Value::Integer(lo | (hi << 8))
        }
        DWORD_PREFIX => {
            let mut v = 0u64;
            for i in 0..4u64 {
                v |= (next_u8(buf, cur)? as u64) << (i * 8);
            }
            Value::Integer(v)
        }
        QWORD_PREFIX => {
            let mut v = 0u64;
            for i in 0..8u64 {
                v |= (next_u8(buf, cur)? as u64) << (i * 8);
            }
            Value::Integer(v)
        }
        STRING_PREFIX => {
            let mut s = String::new();
            loop {
                let c = next_u8(buf, cur)?;
                if c == 0 {
                    break;
                }
                s.push(c as char);
            }
            Value::String(s)
        }

        // Locals
        0x60 => state.local(0),
        0x61 => state.local(1),
        0x62 => state.local(2),
        0x63 => state.local(3),
        0x64 => state.local(4),
        0x65 => state.local(5),
        0x66 => state.local(6),
        0x67 => state.local(7),

        // Args
        0x68 => state.arg(0),
        0x69 => state.arg(1),
        0x6A => state.arg(2),
        0x6B => state.arg(3),
        0x6C => state.arg(4),
        0x6D => state.arg(5),
        0x6E => state.arg(6),

        // StoreOp as TermArg — (src → dest) → returns stored value
        STORE_OP => {
            let src = eval_term_arg(buf, cur, state)?;
            let r = src.clone();
            write_target(buf, cur, src, state)?;
            r
        }

        // Math as TermArg
        ADD_OP => {
            let a = eval_term_arg(buf, cur, state)?.as_integer();
            let b = eval_term_arg(buf, cur, state)?.as_integer();
            let r = Value::Integer(a.wrapping_add(b));
            write_target(buf, cur, r.clone(), state)?;
            r
        }
        SUBTRACT_OP => {
            let a = eval_term_arg(buf, cur, state)?.as_integer();
            let b = eval_term_arg(buf, cur, state)?.as_integer();
            let r = Value::Integer(a.wrapping_sub(b));
            write_target(buf, cur, r.clone(), state)?;
            r
        }
        MULTIPLY_OP => {
            let a = eval_term_arg(buf, cur, state)?.as_integer();
            let b = eval_term_arg(buf, cur, state)?.as_integer();
            let r = Value::Integer(a.wrapping_mul(b));
            write_target(buf, cur, r.clone(), state)?;
            r
        }
        DIVIDE_OP => {
            let a = eval_term_arg(buf, cur, state)?.as_integer();
            let b = eval_term_arg(buf, cur, state)?.as_integer();
            let rem = if b == 0 { 0 } else { a % b };
            let quot = if b == 0 { 0 } else { a / b };
            write_target(buf, cur, Value::Integer(rem), state)?;
            let r = Value::Integer(quot);
            write_target(buf, cur, r.clone(), state)?;
            r
        }
        SHIFT_LEFT_OP => {
            let a = eval_term_arg(buf, cur, state)?.as_integer();
            let b = eval_term_arg(buf, cur, state)?.as_integer();
            let r = Value::Integer(if b >= 64 { 0 } else { a << b });
            write_target(buf, cur, r.clone(), state)?;
            r
        }
        SHIFT_RIGHT_OP => {
            let a = eval_term_arg(buf, cur, state)?.as_integer();
            let b = eval_term_arg(buf, cur, state)?.as_integer();
            let r = Value::Integer(if b >= 64 { 0 } else { a >> b });
            write_target(buf, cur, r.clone(), state)?;
            r
        }
        AND_OP => {
            let a = eval_term_arg(buf, cur, state)?.as_integer();
            let b = eval_term_arg(buf, cur, state)?.as_integer();
            let r = Value::Integer(a & b);
            write_target(buf, cur, r.clone(), state)?;
            r
        }
        NAND_OP => {
            let a = eval_term_arg(buf, cur, state)?.as_integer();
            let b = eval_term_arg(buf, cur, state)?.as_integer();
            let r = Value::Integer(!(a & b));
            write_target(buf, cur, r.clone(), state)?;
            r
        }
        OR_OP => {
            let a = eval_term_arg(buf, cur, state)?.as_integer();
            let b = eval_term_arg(buf, cur, state)?.as_integer();
            let r = Value::Integer(a | b);
            write_target(buf, cur, r.clone(), state)?;
            r
        }
        NOR_OP => {
            let a = eval_term_arg(buf, cur, state)?.as_integer();
            let b = eval_term_arg(buf, cur, state)?.as_integer();
            let r = Value::Integer(!(a | b));
            write_target(buf, cur, r.clone(), state)?;
            r
        }
        XOR_OP => {
            let a = eval_term_arg(buf, cur, state)?.as_integer();
            let b = eval_term_arg(buf, cur, state)?.as_integer();
            let r = Value::Integer(a ^ b);
            write_target(buf, cur, r.clone(), state)?;
            r
        }
        // Increment/Decrement: DefIncrement := IncrementOp SuperName
        // The SuperName is both the source and the destination.
        INCREMENT_OP => {
            let (old, name) = read_super_name_value(buf, cur, state)?;
            let r = Value::Integer(old.as_integer().wrapping_add(1));
            write_super_name_back(name, r.clone(), state);
            r
        }
        DECREMENT_OP => {
            let (old, name) = read_super_name_value(buf, cur, state)?;
            let r = Value::Integer(old.as_integer().wrapping_sub(1));
            write_super_name_back(name, r.clone(), state);
            r
        }
        NOT_OP => {
            let a = eval_term_arg(buf, cur, state)?.as_integer();
            let r = Value::Integer(!a);
            write_target(buf, cur, r.clone(), state)?;
            r
        }

        // ── Conversion opcodes (audit #8) — TermArg form ──────────────
        TO_BUFFER_OP => {
            let src = eval_term_arg(buf, cur, state)?;
            let r = to_buffer(&src);
            write_target(buf, cur, r.clone(), state)?;
            r
        }
        TO_INTEGER_OP => {
            let src = eval_term_arg(buf, cur, state)?;
            let r = to_integer(&src);
            write_target(buf, cur, r.clone(), state)?;
            r
        }
        TO_DECIMAL_STRING_OP => {
            let src = eval_term_arg(buf, cur, state)?;
            let r = to_decimal_string(&src);
            write_target(buf, cur, r.clone(), state)?;
            r
        }
        TO_HEX_STRING_OP => {
            let src = eval_term_arg(buf, cur, state)?;
            let r = to_hex_string(&src);
            write_target(buf, cur, r.clone(), state)?;
            r
        }
        TO_STRING_OP => {
            let src = eval_term_arg(buf, cur, state)?;
            let len = eval_term_arg(buf, cur, state)?.as_integer();
            let r = to_string(&src, len);
            write_target(buf, cur, r.clone(), state)?;
            r
        }
        CONCAT_OP => {
            let a = eval_term_arg(buf, cur, state)?;
            let b = eval_term_arg(buf, cur, state)?;
            let r = concatenate(&a, &b);
            write_target(buf, cur, r.clone(), state)?;
            r
        }

        // Audit #8 — reference / index / size opcodes.
        INDEX_OP => {
            // Index(src, idx, target). For Buffer / String returns
            // the byte at idx; for Package returns the indexed
            // Value. We don't model real ACPI references, so the
            // value is what gets stored — DerefOf becomes
            // identity.
            let src = eval_term_arg(buf, cur, state)?;
            let idx = eval_term_arg(buf, cur, state)?.as_integer() as usize;
            let r = match &src {
                Value::Buffer(b) => Value::Integer(b.get(idx).copied().unwrap_or(0) as u64),
                Value::String(s) => {
                    Value::Integer(s.as_bytes().get(idx).copied().unwrap_or(0) as u64)
                }
                Value::Package(p) => p.get(idx).cloned().unwrap_or(Value::Integer(0)),
                _ => Value::Integer(0),
            };
            write_target(buf, cur, r.clone(), state)?;
            r
        }
        DEREF_OF_OP => {
            // DerefOf(ref). We model references as plain Values
            // already, so this is identity. Real ACPI semantics
            // require following a Reference object; minimal cost
            // for the common DerefOf(Index(...)) pattern that
            // _PRT walking uses.
            eval_term_arg(buf, cur, state)?
        }
        SIZE_OF_OP => {
            // SizeOf(obj). Buffer → byte count; String → char
            // count (excludes NUL); Package → element count.
            let v = eval_term_arg(buf, cur, state)?;
            Value::Integer(match v {
                Value::Buffer(b) => b.len() as u64,
                Value::String(s) => s.len() as u64,
                Value::Package(p) => p.len() as u64,
                _ => 0,
            })
        }
        MID_OP => {
            // Mid(src, idx, len, target). Returns substring /
            // subbuffer of `src` starting at `idx` for `len`
            // bytes, clamped to `src`'s end.
            let src = eval_term_arg(buf, cur, state)?;
            let idx = eval_term_arg(buf, cur, state)?.as_integer() as usize;
            let len = eval_term_arg(buf, cur, state)?.as_integer() as usize;
            let r = match &src {
                Value::Buffer(b) => {
                    let start = idx.min(b.len());
                    let end = (start + len).min(b.len());
                    Value::Buffer(b[start..end].to_vec())
                }
                Value::String(s) => {
                    let bytes = s.as_bytes();
                    let start = idx.min(bytes.len());
                    let end = (start + len).min(bytes.len());
                    Value::String(
                        alloc::string::String::from_utf8_lossy(&bytes[start..end]).into_owned(),
                    )
                }
                _ => Value::Integer(0),
            };
            write_target(buf, cur, r.clone(), state)?;
            r
        }
        OBJECT_TYPE_OP => {
            // ObjectType(obj) — ACPI 6.5 §19.6.93 returns the
            // type code: 0=Uninitialised, 1=Integer, 2=String,
            // 3=Buffer, 4=Package, ...
            let v = eval_term_arg(buf, cur, state)?;
            Value::Integer(match v {
                Value::Integer(_) => 1,
                Value::String(_) => 2,
                Value::Buffer(_) => 3,
                Value::Package(_) => 4,
            })
        }
        REF_OF_OP => {
            // RefOf(name). We don't model real refs so return
            // the looked-up value (identity with DerefOf).
            eval_term_arg(buf, cur, state)?
        }
        MATCH_OP => {
            // Match(SearchPkg, Op1, MatchObj1, Op2, MatchObj2,
            //        StartIndex). ACPI 6.5 §19.6.85: walk
            // SearchPkg starting at StartIndex; return the
            // index of the first element that satisfies BOTH
            // (element Op1 MatchObj1) AND (element Op2 MatchObj2);
            // return Ones (u64::MAX) if nothing matches.
            //
            // Op codes: 0=MTR (always true), 1=MEQ, 2=MLE,
            // 3=MLT, 4=MGE, 5=MGT.
            let pkg = eval_term_arg(buf, cur, state)?;
            let op1 = next_u8(buf, cur)?;
            let m1 = eval_term_arg(buf, cur, state)?;
            let op2 = next_u8(buf, cur)?;
            let m2 = eval_term_arg(buf, cur, state)?;
            let start = eval_term_arg(buf, cur, state)?.as_integer() as usize;
            let items = match pkg {
                Value::Package(items) => items,
                _ => alloc::vec::Vec::new(),
            };
            let mut found = u64::MAX;
            for (i, elem) in items.iter().enumerate().skip(start) {
                if match_check(elem, op1, &m1) && match_check(elem, op2, &m2) {
                    found = i as u64;
                    break;
                }
            }
            Value::Integer(found)
        }

        // Logic
        LAND_OP => {
            let a = eval_term_arg(buf, cur, state)?.as_integer();
            let b = eval_term_arg(buf, cur, state)?.as_integer();
            Value::Integer(if a != 0 && b != 0 { 1 } else { 0 })
        }
        LOR_OP => {
            let a = eval_term_arg(buf, cur, state)?.as_integer();
            let b = eval_term_arg(buf, cur, state)?.as_integer();
            Value::Integer(if a != 0 || b != 0 { 1 } else { 0 })
        }
        LNOT_OP => {
            let a = eval_term_arg(buf, cur, state)?.as_integer();
            Value::Integer(if a == 0 { 1 } else { 0 })
        }
        LEQUAL_OP => {
            // ACPI 6.5 §19.6.86: LEqual operates on Integer, String,
            // and Buffer types element-wise. Coercing to integer (the
            // pre-fix behaviour) makes _DSM UUID comparisons against
            // Buffer literals always succeed-or-fail incorrectly,
            // because both sides truncate to their first 8 bytes.
            let a = eval_term_arg(buf, cur, state)?;
            let b = eval_term_arg(buf, cur, state)?;
            Value::Integer(if values_equal(&a, &b) { 1 } else { 0 })
        }
        LGREATER_OP => {
            // ACPI 6.5 §19.6.87: like LEqual, operates on Integer,
            // String, and Buffer element-wise. Pre-fix this coerced
            // both sides via as_integer() — same Buffer-truncation
            // bug already fixed for LEqual; _DSM and _CRS templates
            // that branch on a Buffer-vs-Buffer ordering would
            // silently take the wrong branch.
            let a = eval_term_arg(buf, cur, state)?;
            let b = eval_term_arg(buf, cur, state)?;
            Value::Integer(if values_cmp(&a, &b) == core::cmp::Ordering::Greater {
                1
            } else {
                0
            })
        }
        LLESS_OP => {
            // ACPI 6.5 §19.6.88, same shape as LGreater.
            let a = eval_term_arg(buf, cur, state)?;
            let b = eval_term_arg(buf, cur, state)?;
            Value::Integer(if values_cmp(&a, &b) == core::cmp::Ordering::Less {
                1
            } else {
                0
            })
        }

        // Buffer: BufferOp PkgLength SizeTermArg ByteList
        BUFFER_OP => {
            let pkg_start = *cur;
            let pkg_len = read_pkg_length(buf, cur)?;
            // SEC-F4 (#1291): clamp pkg_end to the enclosing buffer
            // end so `data_len` below — and the capacity it sizes —
            // cannot exceed the bytes actually present. No-op when
            // the length is honest.
            let pkg_end = pkg_start.saturating_add(pkg_len).min(buf.len());
            // Size is a TermArg (may be any integer).
            let _size = eval_term_arg(buf, cur, state)?.as_integer();
            // Collect remaining bytes as the buffer payload.
            let data_len = pkg_end.saturating_sub(*cur);
            let mut data = Vec::with_capacity(data_len);
            for _ in 0..data_len {
                if *cur >= buf.len() {
                    break;
                }
                data.push(buf[*cur]);
                *cur += 1;
            }
            *cur = pkg_end.min(buf.len());
            Value::Buffer(data)
        }

        // Package: PackageOp PkgLength NumElements TermList
        PACKAGE_OP => {
            let pkg_start = *cur;
            let pkg_len = read_pkg_length(buf, cur)?;
            // SEC-F4 (#1291): clamp pkg_end to the enclosing buffer
            // end (same clamp as BufferOp above). The element count
            // stays a single u8 — safe as-is, do not churn it.
            let pkg_end = pkg_start.saturating_add(pkg_len).min(buf.len());
            let num_elems = next_u8(buf, cur)? as usize;
            let mut items = Vec::with_capacity(num_elems);
            // Evaluate up to num_elems TermArgs within pkg bounds.
            while *cur < pkg_end && items.len() < num_elems {
                let item = eval_term_arg(buf, cur, state)?;
                items.push(item);
            }
            *cur = pkg_end.min(buf.len());
            Value::Package(items)
        }
        // VarPackage (audit #12): VarPackageOp PkgLength
        // NumElementsTermArg TermList. Same shape as PACKAGE_OP
        // but the element count is a TermArg (eval'd) instead
        // of a u8 byte. Used by _DSM that returns dynamically-
        // sized packages and any DSDT routine that builds a
        // package with a runtime length.
        VAR_PACKAGE_OP => {
            let pkg_start = *cur;
            let pkg_len = read_pkg_length(buf, cur)?;
            // SEC-F4 (#1291): clamp pkg_end to the enclosing buffer
            // end, then cap the reservation by the bytes actually
            // present — each element is >= 1 byte, so the count
            // cannot exceed `pkg_end - cur`. A lying NumElements
            // TermArg (a full u64) can no longer reserve a
            // firmware-sized Vec.
            let pkg_end = pkg_start.saturating_add(pkg_len).min(buf.len());
            let num_elems = eval_term_arg(buf, cur, state)?.as_integer() as usize;
            let mut items = Vec::with_capacity(num_elems.min(pkg_end.saturating_sub(*cur)));
            while *cur < pkg_end && items.len() < num_elems {
                let item = eval_term_arg(buf, cur, state)?;
                items.push(item);
            }
            *cur = pkg_end.min(buf.len());
            Value::Package(items)
        }

        // IfOp as TermArg (unusual but handle gracefully).
        IF_OP => {
            let pkg_start = *cur;
            let pkg_len = read_pkg_length(buf, cur)?;
            // SEC-F4 (#1291): clamp pkg_end (and the Else end
            // below) to the enclosing buffer end.
            let pkg_end = pkg_start.saturating_add(pkg_len).min(buf.len());
            let pred = eval_term_arg(buf, cur, state)?.as_integer();
            if pred != 0 {
                // Return last value produced by body — walk and collect.
                let mut last = Value::Integer(0);
                while *cur < pkg_end {
                    last = eval_term_arg(buf, cur, state)?;
                }
                *cur = pkg_end;
                if *cur < buf.len() && buf[*cur] == ELSE_OP {
                    *cur += 1;
                    let es = *cur;
                    let el = read_pkg_length(buf, cur)?;
                    *cur = es.saturating_add(el).min(buf.len());
                }
                last
            } else {
                *cur = pkg_end;
                let mut last = Value::Integer(0);
                if *cur < buf.len() && buf[*cur] == ELSE_OP {
                    *cur += 1;
                    let es = *cur;
                    let el = read_pkg_length(buf, cur)?;
                    let ee = es.saturating_add(el).min(buf.len());
                    while *cur < ee {
                        last = eval_term_arg(buf, cur, state)?;
                    }
                    *cur = ee;
                }
                last
            }
        }

        // NameString as TermArg — namespace lookup.
        b if is_name_lead(b) => {
            *cur -= 1;
            // `read_name_string` roots every name at `\`; strip
            // that root back off a relative name so it goes
            // through the ACPI 6.5 §5.3 upward scope search from
            // the method's scope (same shape as `write_target`'s
            // Store-target fix). Without this, `Return (RBUF)`
            // from inside `\PMFX.APMF` looked up `\RBUF`, missed,
            // and silently returned Integer(0) — the
            // `smoke_pmf_aml_firmware_evaluates_apmf` failure.
            let relative = !matches!(
                buf.get(*cur).copied().unwrap_or(0),
                ROOT_CHAR | PARENT_PREFIX
            );
            let name = read_name_string(buf, cur, "\\")?;
            let lookup = if relative {
                name.strip_prefix('\\').unwrap_or(&name)
            } else {
                name.as_str()
            };
            // Look up the node and return its value. For Unparsed
            // bodies (Buffer / Package literals stored in Name
            // nodes) we follow the (offset, length) into the AML
            // store and run the stateless `decode_value` so a
            // `Return (PRTP)` after a `Method(_PRT)` returns the
            // actual Package, not Integer(0).
            let resolved = resolve_name(lookup, &state.scope);
            match resolved {
                Some(node) => match node.kind {
                    // Method invocation as TermArg (audit #1, the
                    // headline blocker for Renoir _CRS / _DSM
                    // chains). Read N TermArgs from the byte
                    // stream where N = method_flags & 0x07
                    // (ArgCount), recursively call evaluate_method
                    // with those args, return its value. Pre-fix
                    // this branch resolved the Method node to its
                    // value (None → Integer(0)) and silently
                    // dropped the call — every helper-method
                    // detour in DSDT/SSDT returned 0.
                    crate::NodeKind::Method => {
                        let argc = (node.method_flags & 0x07) as usize;
                        let mut args: alloc::vec::Vec<Value> = alloc::vec::Vec::with_capacity(argc);
                        for _ in 0..argc {
                            args.push(eval_term_arg(buf, cur, state)?);
                        }
                        // Recursive evaluate_method, carrying the
                        // caller's live depth (SEC-F1, #1289).
                        // ACPI 6.5 §5.7.5 leaves the max depth
                        // "implementation defined"; the numeric
                        // cap in `crate::MAX_METHOD_CALL_DEPTH`
                        // is now the policy. The old comment
                        // claimed we "lean on the kernel stack
                        // guard (~64 KiB)": there is no guard
                        // page — the task stack is 32 KiB with
                        // only a canary tripwire
                        // (`scheduler/src/stackful.rs`), so the
                        // guard was never a backstop, let alone
                        // a policy.
                        //
                        // The call is in value position, so every
                        // failure propagates — including a void
                        // callee (`NoReturnValue` via
                        // `into_value`): a method used as an
                        // operand has no value to contribute, and
                        // the pre-existing fallback to
                        // `Integer(0)` fabricated one (a missing
                        // optional helper silently read as zero).
                        // Statement-level calls are different:
                        // they discard the value, so `Void` is
                        // success there.
                        evaluate_method_completion_with_depth(&node.path, &args, state.call_depth)?
                            .into_value()?
                    }
                    // BufferField read (audit #9). Returns the
                    // bit-slice as Integer (max 64 bits).
                    crate::NodeKind::BufferField => {
                        Value::Integer(crate::read_buffer_field(&node.path))
                    }
                    // Field read (audit #2/#3 sister of write).
                    // Routes through oregion::read_field so the
                    // returned value reflects current hardware
                    // state, not the namespace cache. A failed
                    // read fails closed (`FieldAccess`) instead of
                    // the pre-existing `unwrap_or(0)`, which made
                    // a dead field indistinguishable from a live
                    // zero.
                    crate::NodeKind::Field => Value::Integer(
                        crate::oregion::read_field(&node.path)
                            .map_err(|_| AmlError::FieldAccess)?,
                    ),
                    _ => match node.value {
                        Some(NameValue::Integer(v)) => Value::Integer(v),
                        Some(NameValue::String(s)) => Value::String(s),
                        // Live values stored by an earlier `Store`
                        // (see `value_to_name_value`) read back as
                        // themselves, per ACPI 6.5 §19.6.116.
                        Some(NameValue::Buffer(b)) => Value::Buffer(b),
                        Some(NameValue::Package(p)) => {
                            let mut out = alloc::vec::Vec::with_capacity(p.len());
                            for item in p {
                                out.push(name_value_to_value(item)?);
                            }
                            Value::Package(out)
                        }
                        Some(NameValue::Unparsed { offset, length }) if length > 0 => {
                            // SEC-F4 (#1291): cap the allocation to
                            // the bytes the AML store actually holds
                            // at this offset; the `n < length` check
                            // below fails closed with `Truncated`
                            // instead of the pre-existing
                            // `Integer(0)`, and a decode failure
                            // propagates instead of fabricating 0.
                            let mut body =
                                alloc::vec![0u8; length.min(crate::aml_remaining_len(offset))];
                            let n = crate::copy_aml_bytes(offset, &mut body);
                            if n < length {
                                return Err(AmlError::Truncated);
                            } else {
                                decode_value(&body)?
                            }
                        }
                        // A zero-length Unparsed body has nothing
                        // to decode — fail closed (Truncated).
                        Some(NameValue::Unparsed { .. }) => {
                            return Err(AmlError::Truncated);
                        }
                        // A resolved object that holds no value
                        // (Device / Scope / … referenced as a
                        // TermArg): no `Value` representation for
                        // object references exists, and
                        // `ObjectType(<device>)` reads through
                        // this arm, so keep the historical
                        // `Integer(0)` here rather than aborting
                        // the method. Known limitation — see
                        // `AmlError::TypeMismatch`.
                        None => Value::Integer(0),
                    },
                },
                // The name resolved to no node at all — the #2673
                // shape (`Return (RBUF)` missing and silently
                // reading as zero). Fail closed.
                None => return Err(AmlError::NameNotFound),
            }
        }

        // ── NotifyOp (0x86) as TermArg ────────────────────────────────────
        0x86 => {
            let target = read_name_string(buf, cur, "\\")?;
            let value = eval_term_arg(buf, cur, state)?.as_integer();
            crate::sync::dispatch_notify(&target, value);
            Value::Integer(0)
        }

        // ── Extended opcodes (0x5B prefix) as TermArg ─────────────────────
        0x5B => {
            let ext = next_u8(buf, cur)?;
            match ext {
                // StallOp: 0x5B 0x21  TermArg
                0x21 => {
                    let us = eval_term_arg(buf, cur, state)?.as_integer();
                    // SEC-F6 (#1301): over-cap Stall aborts the
                    // method (ACPICA AE_AML_OPERAND_VALUE).
                    crate::sync::stall(us)?;
                    Value::Integer(0)
                }
                // SleepOp: 0x5B 0x22  TermArg
                0x22 => {
                    let ms = eval_term_arg(buf, cur, state)?.as_integer();
                    crate::sync::sleep(ms);
                    Value::Integer(0)
                }
                // AcquireOp: 0x5B 0x23  SuperName  u16-timeout
                // Returns Integer(0) = acquired, Integer(1) = timeout (ACPI spec).
                0x23 => {
                    let name = read_name_string(buf, cur, "\\")?;
                    let lo = next_u8(buf, cur)? as u16;
                    let hi = next_u8(buf, cur)? as u16;
                    let timeout = lo | (hi << 8);
                    match crate::sync::acquire(&name, timeout) {
                        Ok(true) => Value::Integer(0),  // acquired
                        Ok(false) => Value::Integer(1), // timeout
                        Err(_) => Value::Integer(1),
                    }
                }
                // SignalOp: 0x5B 0x24  SuperName
                0x24 => {
                    let name = read_name_string(buf, cur, "\\")?;
                    let _ = crate::sync::signal(&name);
                    Value::Integer(0)
                }
                // WaitOp: 0x5B 0x25  SuperName  TermArg(timeout)
                // Returns Integer(0) = signaled, Integer(1) = timeout (ACPI spec).
                0x25 => {
                    let name = read_name_string(buf, cur, "\\")?;
                    let timeout = eval_term_arg(buf, cur, state)?.as_integer();
                    match crate::sync::wait(&name, timeout as u16) {
                        Ok(true) => Value::Integer(0),  // signaled
                        Ok(false) => Value::Integer(1), // timeout
                        Err(_) => Value::Integer(1),
                    }
                }
                // ResetOp: 0x5B 0x26  SuperName
                0x26 => {
                    let name = read_name_string(buf, cur, "\\")?;
                    let _ = crate::sync::reset(&name);
                    Value::Integer(0)
                }
                // ReleaseOp: 0x5B 0x27  SuperName
                0x27 => {
                    let name = read_name_string(buf, cur, "\\")?;
                    let _ = crate::sync::release(&name);
                    Value::Integer(0)
                }
                // FatalOp: 0x5B 0x32  u8-type  u32-code  TermArg
                0x32 => {
                    let _ftype = next_u8(buf, cur)?;
                    let mut code = 0u32;
                    for i in 0..4u32 {
                        code |= (next_u8(buf, cur)? as u32) << (i * 8);
                    }
                    let _arg = eval_term_arg(buf, cur, state)?.as_integer();
                    let _ = code;
                    Value::Integer(0)
                }
                // Unknown — fail closed. An unhandled opcode in
                // value position used to fabricate `Integer(0)`,
                // so a method hitting an unimplemented opcode
                // silently computed on zero.
                _ => return Err(AmlError::UnsupportedOpcode),
            }
        }

        // Default: an unhandled opcode in TermArg position fails
        // closed instead of fabricating `Integer(0)` (same
        // discipline as the extended-opcode arm above).
        _ => return Err(AmlError::UnsupportedOpcode),
    };
    Ok(v)
}

/// A reference to a SuperName (LocalN, ArgN, or named path).
/// Used by `Increment`/`Decrement` which need a read-modify-write.
enum SuperNameRef {
    Local(usize),
    Arg(usize),
    Named(String),
    Null,
}

/// Read the current value of a SuperName at `*cur` and consume the
/// SuperName specifier. Returns `(current_value, ref_for_write_back)`.
fn read_super_name_value(
    buf: &[u8],
    cur: &mut usize,
    state: &mut EvalState,
) -> Result<(Value, SuperNameRef), AmlError> {
    if *cur >= buf.len() {
        return Err(AmlError::Truncated);
    }
    let b = buf[*cur];
    match b {
        0x00 => {
            *cur += 1;
            Ok((Value::Integer(0), SuperNameRef::Null))
        }
        0x60..=0x67 => {
            let idx = (b - 0x60) as usize;
            *cur += 1;
            Ok((state.local(idx), SuperNameRef::Local(idx)))
        }
        0x68..=0x6E => {
            let idx = (b - 0x68) as usize;
            *cur += 1;
            Ok((state.arg(idx), SuperNameRef::Arg(idx)))
        }
        b if is_name_lead(b) => {
            let name = read_name_string(buf, cur, "\\")?;
            let val = match crate::find_node(&name) {
                Some(node) => match node.value {
                    Some(nv) => name_value_to_value(nv)?,
                    // A resolved object that holds no value
                    // cannot be incremented / decremented.
                    None => return Err(AmlError::TypeMismatch),
                },
                // Incrementing / decrementing a name that does
                // not exist is not a zero — fail closed.
                None => return Err(AmlError::NameNotFound),
            };
            Ok((val, SuperNameRef::Named(name)))
        }
        _ => {
            // A malformed SuperName byte is not a null target —
            // fail closed instead of fabricating `(0, Null)`.
            Err(AmlError::UnsupportedOpcode)
        }
    }
}

/// Write back to a SuperNameRef (after read-modify-write).
fn write_super_name_back(name: SuperNameRef, value: Value, state: &mut EvalState) {
    match name {
        SuperNameRef::Local(i) => state.set_local(i, value),
        SuperNameRef::Arg(i) => state.set_arg(i, value),
        SuperNameRef::Named(p) => update_node_value(&p, value),
        SuperNameRef::Null => {}
    }
}

/// Write a value to the target encoded at `*cur`.
///
/// Target grammar: NullName (0x00) | LocalN | ArgN | NameString.
fn write_target(
    buf: &[u8],
    cur: &mut usize,
    value: Value,
    state: &mut EvalState,
) -> Result<(), AmlError> {
    if *cur >= buf.len() {
        return Err(AmlError::Truncated);
    }
    let b = buf[*cur];
    match b {
        0x00 => {
            *cur += 1;
        } // NullName — discard.
        0x60..=0x67 => {
            *cur += 1;
            state.set_local((b - 0x60) as usize, value);
        }
        0x68..=0x6E => {
            *cur += 1;
            state.set_arg((b - 0x68) as usize, value);
        }
        b if is_name_lead(b) => {
            // Named target — resolve. Routing:
            //  - Field:        oregion::write_field (drives HW)
            //  - BufferField:  splice into the source Buffer
            //                  (audit #9 — _CRS template fill-in)
            //  - other:        update the Name node's value cache
            // `read_name_string` roots every name at `\`; a relative
            // target (no `\`/`^` prefix) must instead go through the
            // ACPI 6.5 §5.3 upward scope search, so strip that root back
            // off before resolving and store into the node actually found.
            let relative = !matches!(b, ROOT_CHAR | PARENT_PREFIX);
            let name = read_name_string(buf, cur, "\\")?;
            let lookup = if relative {
                name.strip_prefix('\\').unwrap_or(&name)
            } else {
                name.as_str()
            };
            let resolved = resolve_name(lookup, &state.scope);
            let name = resolved.as_ref().map_or(name.clone(), |n| n.path.clone());
            match resolved.as_ref().map(|n| n.kind) {
                Some(crate::NodeKind::Field) => {
                    let _ = crate::oregion::write_field(&name, value.as_integer());
                }
                Some(crate::NodeKind::BufferField) => {
                    if let Some(bf) = resolved.and_then(|n| n.buffer_field) {
                        crate::write_buffer_field(
                            &bf.source_path,
                            bf.bit_offset,
                            bf.bit_length,
                            value.as_integer(),
                        );
                    }
                }
                _ => update_node_value(&name, value),
            }
        }
        _ => {
            // Unexpected target byte — skip it.
            *cur += 1;
        }
    }
    Ok(())
}

/// Convert a live evaluator [`Value`] into the namespace's stored
/// [`NameValue`] form (used for runtime `Store`s into a name).
///
/// ACPI 6.5 §19.6.116: `Store` copies the source object into the
/// destination, and a later read of the name yields the stored
/// object itself. Live values therefore belong in the mutable
/// `NameValue::Buffer` / `NameValue::Package` variants, which own
/// their bytes. `NameValue::Unparsed` is only meaningful for
/// literal terms parsed out of a static AML table — its
/// `(offset, length)` points into the AML store — so mapping a
/// runtime value onto `Unparsed { offset: 0, .. }` silently
/// destroyed the data: the stored bytes were dropped and later
/// reads either decoded the table header at offset 0 or, via
/// `find_node`, saw no `Buffer` at all. That was the defect behind
/// the Dell/HP WMI fixture conversations (a firmware method's
/// `Store(Arg2, LAST)` recorder read back nothing even though the
/// caller had sent the exact pinned buffer).
fn value_to_name_value(value: Value) -> NameValue {
    match value {
        Value::Integer(v) => NameValue::Integer(v),
        Value::String(s) => NameValue::String(s),
        Value::Buffer(b) => NameValue::Buffer(b),
        Value::Package(p) => NameValue::Package(p.into_iter().map(value_to_name_value).collect()),
    }
}

/// Convert a stored [`NameValue`] back into a live evaluator
/// [`Value`] (the inverse of [`value_to_name_value`]). `Unparsed`
/// bodies — reachable for statically parsed names and package
/// elements — decode from the AML store, mirroring the top-level
/// name read in `eval_term_arg`.
///
/// NOTE (SEC-F1, #1289): this recurses over nested `Package`
/// elements with no independent gauge. That is bounded by
/// construction, not by luck: every stored `Package` is built
/// either by the evaluator's `PackageOp` arm (nested through the
/// `eval_term_arg` gauge, so at most `MAX_EVAL_NESTING` deep)
/// or by `value_to_name_value` from an already-evaluated `Value`
/// (same bound). If a future constructor ever builds a stored
/// package outside the evaluator, this function needs its own
/// depth parameter.
///
/// Fallible since the silent-zero sweep: a truncated or
/// undecodable `Unparsed` body fails closed (`Truncated` / the
/// decode error) instead of fabricating `Integer(0)` — the shape
/// `evaluate_sta_for` already guarded against by hand.
fn name_value_to_value(nv: NameValue) -> Result<Value, AmlError> {
    match nv {
        NameValue::Integer(v) => Ok(Value::Integer(v)),
        NameValue::String(s) => Ok(Value::String(s)),
        NameValue::Buffer(b) => Ok(Value::Buffer(b)),
        NameValue::Package(p) => {
            let mut out = alloc::vec::Vec::with_capacity(p.len());
            for item in p {
                out.push(name_value_to_value(item)?);
            }
            Ok(Value::Package(out))
        }
        NameValue::Unparsed { offset, length } if length > 0 => {
            // SEC-F4 (#1291): cap the allocation to the bytes the
            // AML store actually holds at this offset; the `n <
            // length` check below fails closed with `Truncated`
            // instead of the pre-existing `Integer(0)`, and a
            // decode failure propagates.
            let mut body = alloc::vec![0u8; length.min(crate::aml_remaining_len(offset))];
            let n = crate::copy_aml_bytes(offset, &mut body);
            if n < length {
                Err(AmlError::Truncated)
            } else {
                decode_value(&body)
            }
        }
        NameValue::Unparsed { .. } => Err(AmlError::Truncated),
    }
}

/// Update a `Name` node's value in the global namespace.
fn update_node_value(path: &str, value: Value) {
    crate::update_name_value(path, value_to_name_value(value));
}

// ── Low-level helpers ─────────────────────────────────────────────────────────

/// ACPI 6.5 §19.6.86 LEqual semantics: Integer/Integer compare
/// numerically; String/String and Buffer/Buffer compare element-wise.
/// Mixed types fall back to integer coercion (matches the prior
/// behaviour for the integer-vs-integer common case).
fn values_equal(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Buffer(x), Value::Buffer(y)) => x == y,
        (Value::String(x), Value::String(y)) => x == y,
        (Value::Package(x), Value::Package(y)) => x == y,
        _ => a.as_integer() == b.as_integer(),
    }
}

/// ACPI 6.5 §19.6.143 ToBuffer. Integer → 8-byte little-endian
/// buffer; String → UTF-8 bytes + trailing NUL; Buffer → identity.
fn to_buffer(v: &Value) -> Value {
    match v {
        Value::Integer(n) => Value::Buffer(n.to_le_bytes().to_vec()),
        Value::String(s) => {
            let mut b = s.as_bytes().to_vec();
            b.push(0);
            Value::Buffer(b)
        }
        Value::Buffer(b) => Value::Buffer(b.clone()),
        Value::Package(_) => Value::Buffer(alloc::vec::Vec::new()),
    }
}

/// ACPI 6.5 §19.6.146 ToInteger. Integer → identity; Buffer → first
/// 8 bytes as u64 little-endian; String → parsed decimal or
/// `0x`-prefix hex (case-insensitive).
fn to_integer(v: &Value) -> Value {
    match v {
        Value::Integer(_) => v.clone(),
        Value::Buffer(_) => Value::Integer(v.as_integer()),
        Value::String(s) => {
            let s = s.trim();
            let n = if let Some(stripped) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
                u64::from_str_radix(stripped, 16).unwrap_or(0)
            } else {
                s.parse::<u64>().unwrap_or(0)
            };
            Value::Integer(n)
        }
        Value::Package(_) => Value::Integer(0),
    }
}

/// ACPI 6.5 §19.6.147 ToString(Buffer, Length). Stops at the first
/// NUL byte or `len` bytes, whichever comes first. `len = u64::MAX`
/// (the spec sentinel "ones") means "until NUL or end".
fn to_string(v: &Value, len: u64) -> Value {
    let bytes: alloc::vec::Vec<u8> = match v {
        Value::Buffer(b) => b.clone(),
        Value::String(s) => s.as_bytes().to_vec(),
        Value::Integer(n) => n.to_le_bytes().to_vec(),
        Value::Package(_) => alloc::vec::Vec::new(),
    };
    let cap = if len == u64::MAX || len > bytes.len() as u64 {
        bytes.len()
    } else {
        len as usize
    };
    let mut out = alloc::string::String::new();
    for &b in bytes.iter().take(cap) {
        if b == 0 {
            break;
        }
        out.push(b as char);
    }
    Value::String(out)
}

/// ACPI 6.5 §19.6.144 ToDecimalString. Integer → decimal text;
/// Buffer → comma-joined per-byte decimals; String → identity.
fn to_decimal_string(v: &Value) -> Value {
    use core::fmt::Write as _;
    match v {
        Value::Integer(n) => {
            let mut s = alloc::string::String::new();
            let _ = write!(&mut s, "{}", n);
            Value::String(s)
        }
        Value::String(s) => Value::String(s.clone()),
        Value::Buffer(b) => {
            let mut s = alloc::string::String::new();
            for (i, byte) in b.iter().enumerate() {
                if i > 0 {
                    s.push(',');
                }
                let _ = write!(&mut s, "{}", byte);
            }
            Value::String(s)
        }
        Value::Package(_) => Value::String(alloc::string::String::new()),
    }
}

/// ACPI 6.5 §19.6.145 ToHexString. Same shape as ToDecimalString
/// but `0xNN` (uppercase) per byte.
fn to_hex_string(v: &Value) -> Value {
    use core::fmt::Write as _;
    match v {
        Value::Integer(n) => {
            let mut s = alloc::string::String::new();
            let _ = write!(&mut s, "{:X}", n);
            Value::String(s)
        }
        Value::String(s) => Value::String(s.clone()),
        Value::Buffer(b) => {
            let mut s = alloc::string::String::new();
            for (i, byte) in b.iter().enumerate() {
                if i > 0 {
                    s.push(',');
                }
                let _ = write!(&mut s, "0x{:02X}", byte);
            }
            Value::String(s)
        }
        Value::Package(_) => Value::String(alloc::string::String::new()),
    }
}

/// ACPI 6.5 §19.6.21 Concatenate. Type of result follows type of
/// `a`: two integers → 16-byte buffer; two strings → joined string;
/// two buffers → joined buffer. Mixed types coerce `b` to `a`'s type.
fn concatenate(a: &Value, b: &Value) -> Value {
    match a {
        Value::Integer(x) => {
            // Integer + anything → buffer of `x` then `b` coerced
            // to buffer.
            let mut out = x.to_le_bytes().to_vec();
            if let Value::Buffer(b2) = to_buffer(b) {
                out.extend_from_slice(&b2);
            }
            Value::Buffer(out)
        }
        Value::String(s) => {
            let mut out = s.clone();
            match b {
                Value::String(t) => out.push_str(t),
                Value::Integer(n) => {
                    use core::fmt::Write as _;
                    let _ = write!(&mut out, "{}", n);
                }
                Value::Buffer(_) => {
                    if let Value::String(t) = to_string(b, u64::MAX) {
                        out.push_str(&t);
                    }
                }
                Value::Package(_) => {}
            }
            Value::String(out)
        }
        Value::Buffer(x) => {
            let mut out = x.clone();
            if let Value::Buffer(b2) = to_buffer(b) {
                out.extend_from_slice(&b2);
            }
            Value::Buffer(out)
        }
        Value::Package(_) => a.clone(),
    }
}

/// Match opcode predicate (ACPI 6.5 §19.6.85). `op` is one of
/// MTR(0)/MEQ(1)/MLE(2)/MLT(3)/MGE(4)/MGT(5).
fn match_check(elem: &Value, op: u8, target: &Value) -> bool {
    use core::cmp::Ordering as O;
    match op {
        0 => true, // MTR — match everything
        1 => values_equal(elem, target),
        2 => matches!(values_cmp(elem, target), O::Less | O::Equal),
        3 => matches!(values_cmp(elem, target), O::Less),
        4 => matches!(values_cmp(elem, target), O::Greater | O::Equal),
        5 => matches!(values_cmp(elem, target), O::Greater),
        _ => false,
    }
}

/// Ordering comparison for `LGreater` / `LLess`. ACPI 6.5 §19.6.87 and
/// §19.6.88 say these operate on Integer, String, and Buffer types — the
/// same coverage as `LEqual`. Buffer and String compare lexicographically.
/// Mixed types fall back to integer coercion (matches the integer-only
/// pre-fix behaviour for the common case). Package ordering isn't defined
/// by ACPI; we coerce to integer so the result is at least deterministic.
fn values_cmp(a: &Value, b: &Value) -> core::cmp::Ordering {
    match (a, b) {
        (Value::Buffer(x), Value::Buffer(y)) => x.cmp(y),
        (Value::String(x), Value::String(y)) => x.cmp(y),
        _ => a.as_integer().cmp(&b.as_integer()),
    }
}

#[inline]
fn next_u8(buf: &[u8], cur: &mut usize) -> Result<u8, AmlError> {
    buf.get(*cur)
        .copied()
        .inspect(|_| {
            *cur += 1;
        })
        .ok_or(AmlError::Truncated)
}

/// PkgLength: 1-4 bytes. Returns the total length (including the PkgLength
/// bytes themselves). Mirrors the implementation in lib.rs.
fn read_pkg_length(buf: &[u8], cur: &mut usize) -> Result<usize, AmlError> {
    let first = next_u8(buf, cur)?;
    let extra = (first >> 6) & 0x3;
    let mut len: usize = if extra == 0 {
        (first & 0x3F) as usize
    } else {
        (first & 0x0F) as usize
    };
    for i in 0..extra {
        let next = next_u8(buf, cur)?;
        len |= (next as usize) << (4 + 8 * i as usize);
    }
    Ok(len)
}

/// True for bytes that can start a NameString (root char, parent prefix,
/// dual/multi name prefix, or first char of a NameSeg).
#[inline]
fn is_name_lead(b: u8) -> bool {
    matches!(
        b,
        ROOT_CHAR | PARENT_PREFIX | DUAL_NAME_PREFIX | MULTI_NAME_PREFIX
    ) || b.is_ascii_uppercase()
        || b == b'_'
}

/// Parse a NameString from `buf[*cur..]`, relative to `parent`.
/// Advances `*cur` past the consumed bytes.
fn read_name_string(buf: &[u8], cur: &mut usize, parent: &str) -> Result<String, AmlError> {
    let mut s = String::new();

    let first = *buf.get(*cur).ok_or(AmlError::Truncated)?;
    if first == ROOT_CHAR {
        *cur += 1;
        s.push('\\');
    } else {
        // Handle parent prefixes.
        let mut up = 0usize;
        while *cur < buf.len() && buf[*cur] == PARENT_PREFIX {
            *cur += 1;
            up += 1;
        }
        // Build absolute prefix by popping `up` segments off parent.
        let mut base = if parent.is_empty() {
            String::from("\\")
        } else {
            String::from(parent)
        };
        for _ in 0..up {
            if let Some(dot) = base.rfind('.') {
                base.truncate(dot);
            } else if base.len() > 1 {
                base.truncate(1);
            }
        }
        s.push_str(&base);
    }

    // Decode name-path portion.
    let pfx = *buf.get(*cur).ok_or(AmlError::Truncated)?;
    let (segs, consumed_pfx) = if pfx == DUAL_NAME_PREFIX {
        (2usize, 1usize)
    } else if pfx == MULTI_NAME_PREFIX {
        if *cur + 1 >= buf.len() {
            return Err(AmlError::Truncated);
        }
        let count = buf[*cur + 1] as usize;
        (count, 2usize)
    } else if pfx == 0x00 {
        // NullName.
        *cur += 1;
        return Ok(s);
    } else {
        (1usize, 0usize)
    };
    *cur += consumed_pfx;

    for i in 0..segs {
        if *cur + 4 > buf.len() {
            return Err(AmlError::Truncated);
        }
        let bytes = &buf[*cur..*cur + 4];
        *cur += 4;
        let c0 = bytes[0];
        if !(c0.is_ascii_uppercase() || c0 == b'_') {
            return Err(AmlError::BadNameSegment);
        }
        // Separate segments with '.', except: a leading '\' / "^" prefix
        // (already in `s`) joins the first segment directly, and an empty
        // `s` gets no leading dot.
        if i > 0 || (!s.ends_with('\\') && !s.is_empty()) {
            s.push('.');
        }
        let mut end = 4;
        while end > 0 && bytes[end - 1] == b'_' {
            end -= 1;
        }
        if end == 0 {
            end = 1;
        }
        for c in &bytes[..end] {
            s.push(*c as char);
        }
    }
    Ok(s)
}
