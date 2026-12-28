// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! AML method evaluator.
//!
//! Walks AML opcode sequences inside a Method body and returns a Value.
//! Implements the subset of ACPI 6.5 §20 needed to evaluate _STA / _PIC /
//! _OSC and common math/logic patterns.
//!
//! Linux reference: b90c984d615e8ce2af96f5b1411a962d83fed2ad,
//! drivers/acpi/acpica/dsobject.c::acpi_ds_build_internal_buffer_obj and
//! dspkginit.c::acpi_ds_build_internal_package_obj for declared aggregate extents;
//! exoparg1.c / exresolv.c for ObjectType and NULL element read behavior.
//! Independent Rust implementation; explicit object budgets below are NARF policy.

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;

use crate::{AmlError, AmlNode, NameValue, NodeKind, Value as PublicValue};
use narf_lib::tcb_arena::{TcbArc, TcbString};
#[path = "eval_object.rs"]
mod objects;
pub(crate) use objects::Object;
use objects::{Bytes, Object as Value, Reference, Slot};
#[path = "eval_convert.rs"]
mod convert;
#[path = "eval_load.rs"]
mod load_ops;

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
    budget: TcbArc<crate::budget::ExecutionBudget>,
    locals: [Slot; 8],
    args: narf_lib::tcb_arena::TcbVec<Slot>,
    /// Current method's scope path. Audit #15: ACPI 6.5 §5.3
    /// resolves a relative NameString by trying the current
    /// scope, then each parent up to root. Pre-fix the eval
    /// fell back to a suffix-search across the entire namespace,
    /// which returned the wrong node when two devices defined a
    /// same-named child (`PRTP` etc.). With `scope` populated we
    /// walk parent paths properly.
    scope: TcbString,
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
    /// Namespace nodes this frame created that die with it.
    temporaries: Temporaries,
}

/// Fields a method created over an Arg, Local or other unnamed Buffer.
/// ACPICA deletes the nodes a method created when it returns
/// (dsmethod.c::acpi_ds_terminate_control_method); dropping the frame's
/// state does the same here on every exit: `Return`, fall-through or error.
///
/// LINUX-GAP: method-local `Name`s and fields over a named Buffer outlive
/// the method here (each evaluation reuses its node), where ACPICA deletes
/// them too.
struct Temporaries {
    frame: u64,
    paths: narf_lib::tcb_arena::TcbVec<TcbString>,
}

impl Temporaries {
    fn new() -> Self {
        static NEXT_FRAME: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(1);
        Self {
            frame: NEXT_FRAME.fetch_add(1, core::sync::atomic::Ordering::Relaxed),
            paths: narf_lib::tcb_arena::TcbVec::new(),
        }
    }
}

impl Drop for Temporaries {
    fn drop(&mut self) {
        if !self.paths.is_empty() {
            crate::remove_bound_fields(&self.paths, self.frame);
        }
    }
}

impl EvalState {
    fn new(args: &[Value]) -> Self {
        Self::with_scope(args, "\\")
    }

    fn with_scope(args: &[Value], scope: &str) -> Self {
        // Rust doesn't let us `[Value::Integer(0); 8]` (non-Copy), so build
        // the array manually.
        Self {
            budget: crate::sync::execution_budget(),
            locals: core::array::from_fn(|_| Object::slot(Value::Integer(0))),
            args: args.iter().cloned().map(Object::slot).collect(),
            scope: TcbString::copy_from_str(scope),
            call_depth: 0,
            nest_depth: 0,
            temporaries: Temporaries::new(),
        }
    }

    fn local(&self, idx: usize) -> Value {
        self.locals[idx].lock().clone()
    }
    fn arg(&self, idx: usize) -> Value {
        self.args
            .get(idx)
            .map(|v| v.lock().clone())
            .unwrap_or(Value::Integer(0))
    }
    fn set_local(&mut self, idx: usize, v: Value) {
        *self.locals[idx].lock() = v;
    }
    fn set_arg(&mut self, idx: usize, value: Value) -> Result<(), AmlError> {
        let slot = self.args.get(idx).ok_or(AmlError::OperandValue)?;
        let current = slot.lock().clone();
        match current {
            Value::Reference(Reference::Named(path)) => {
                // ACPICA dsmthdat.c: an Arg containing RefOf(Name) forwards
                // Store without implicit conversion; a Local is overwritten.
                if crate::find_node(path.as_str()).is_some_and(|node| node.kind == NodeKind::Name) {
                    return replace_named_object(path.as_str(), value.copy_for_local()?);
                }
                return store_named_object(path.as_str(), value);
            }
            Value::Reference(reference @ Reference::Slot(_)) => return reference.write(value),
            _ => {}
        }
        let value = value.copy_for_local()?;
        *slot.lock() = value;
        Ok(())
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
#[derive(Clone, Debug)]
enum MethodCompletion {
    /// The method completed without `Return` (empty body or
    /// fall-through). Legitimate for void methods (`_BCM`, `_PTS`,
    /// `_ON`, …); meaningless as an operand value.
    Void,
    /// The method executed `Return(v)`.
    Value(Value),
}

impl MethodCompletion {
    /// Extract the returned value, or fail closed when the method
    /// was void. Value-requiring readers (battery `_BST`, thermal
    /// `_TMP`, `_PSR`, `_BQC`, `_PRT`/`_CRS`/`_STA`, WMI query
    /// blocks, `_DSM`) use this so a void method reads as an error
    /// instead of a fabricated zero.
    pub fn into_value(self) -> Result<Value, AmlError> {
        match self {
            MethodCompletion::Value(v) => Ok(v),
            MethodCompletion::Void => Err(AmlError::NoReturnValue),
        }
    }
}

/// Public method result. Returned buffers/packages are owned snapshots; mutable
/// interpreter object identity never escapes this boundary.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Completion {
    Void,
    Value(PublicValue),
}
impl Completion {
    pub fn into_value(self) -> Result<PublicValue, AmlError> {
        match self {
            Self::Void => Err(AmlError::NoReturnValue),
            Self::Value(v) => Ok(v),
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
pub fn evaluate_method(path: &str, args: &[PublicValue]) -> Result<PublicValue, AmlError> {
    match evaluate_method_completion(path, args)? {
        Completion::Value(v) => Ok(v),
        Completion::Void => Ok(PublicValue::Integer(0)),
    }
}

/// Evaluate an AML method that must return a value. Strict
/// shorthand for `evaluate_method_completion(path, args)?` +
/// `MethodCompletion::into_value()`: a void method fails closed with
/// `AmlError::NoReturnValue` instead of reading as a fabricated
/// `Integer(0)`. This is the entry point for value-requiring
/// readers (`_BST`/`_BIX`, `_TMP`, `_PSR`, `_BQC`,
/// `_PRT`/`_CRS`/`_STA`, WMI query blocks, `_DSM`, `APMF`).
pub fn evaluate_method_value(path: &str, args: &[PublicValue]) -> Result<PublicValue, AmlError> {
    evaluate_method_completion(path, args)?.into_value()
}

/// Evaluate an AML method, distinguishing a `Return(v)` from a
/// void completion. Same walk as [`evaluate_method`], but the
/// strict discipline: a void method is `Ok(MethodCompletion::Void)`,
/// never a fabricated `Integer(0)`.
pub fn evaluate_method_completion(
    path: &str,
    args: &[PublicValue],
) -> Result<Completion, AmlError> {
    let _sync_scope = crate::sync::evaluation_scope()?;
    let args = args
        .iter()
        .cloned()
        .map(Object::from_value)
        .collect::<Result<Vec<_>, _>>()?;
    match evaluate_method_completion_with_depth(path, &args, 0)? {
        MethodCompletion::Void => Ok(Completion::Void),
        MethodCompletion::Value(value) => Ok(Completion::Value(value.snapshot()?)),
    }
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
) -> Result<MethodCompletion, AmlError> {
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
        return Ok(MethodCompletion::Value(predefined_osi(args)));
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
        return Ok(MethodCompletion::Void);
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

    // 3. A Serialized method, or one that creates named objects, admits one
    //    caller at a time (dsmethod.c::acpi_ds_begin_method_execution).
    let _run = crate::interpreter::begin_method(path, node.method_flags, &body, depth != 0)?;

    // Method-local Name/CreateField declarations live under the method;
    // lexical lookup then walks outward to its device and root.
    let mut state = EvalState::with_scope(args, path);
    state.call_depth = depth + 1;
    let mut cur = 0usize;
    let completion = walk_term_list(&body, &mut cur, body.len(), &mut state)?;
    state.budget.check_deadline()?;
    match completion {
        Signal::Return(v) => Ok(MethodCompletion::Value(v)),
        _ => Ok(MethodCompletion::Void),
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
pub fn evaluate_object(path: &str, args: &[PublicValue]) -> Result<PublicValue, AmlError> {
    let _sync_scope = crate::sync::evaluation_scope()?;
    let node = crate::find_node(path).ok_or(AmlError::MethodNotFound)?;
    match node.kind {
        crate::NodeKind::Method => evaluate_method(path, args),
        crate::NodeKind::Name => match node.value {
            Some(_) => named_object(path)?.snapshot(),
            None => Err(AmlError::MethodNotFound),
        },
        _ => Err(AmlError::MethodNotFound),
    }
}

/// [`evaluate_object`] for reference-bearing packages (`_DSD`
/// device properties / hierarchical data): named-object
/// references inside the returned package render as
/// `Value::String(absolute_path)` instead of being
/// dereferenced, so a `remote-endpoint` reference to a Device
/// survives evaluation. Linux's ACPICA returns such elements
/// as `ACPI_TYPE_LOCAL_REFERENCE` handles; this is the owned
/// snapshot equivalent for property/graph parsers.
pub fn evaluate_object_with_references(
    path: &str,
    args: &[PublicValue],
) -> Result<PublicValue, AmlError> {
    let _sync_scope = crate::sync::evaluation_scope()?;
    let node = crate::find_node(path).ok_or(AmlError::MethodNotFound)?;
    match node.kind {
        crate::NodeKind::Method => {
            let args = args
                .iter()
                .cloned()
                .map(Object::from_value)
                .collect::<Result<Vec<_>, _>>()?;
            match evaluate_method_completion_with_depth(path, &args, 0)? {
                MethodCompletion::Value(value) => value.snapshot_with_named_references(),
                MethodCompletion::Void => Err(AmlError::NoReturnValue),
            }
        }
        crate::NodeKind::Name => match node.value {
            Some(_) => named_object(path)?.snapshot_with_named_references(),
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
    // An unrelated device's same-named object is not in this scope.
    None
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
        let mut pr0 = node.path.to_string();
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
        // Region path looks like `\\_SB.PCI0.LPC0.EC0.RAM` —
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
        let _ = evaluate_method(
            &path,
            &[PublicValue::Integer(space), PublicValue::Integer(1)],
        );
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
    let bytes = match args.first().and_then(|value| value.resolve().ok()) {
        Some(Value::String(bytes)) => bytes.lock().clone(),
        _ => return FALSE,
    };
    let Ok(s) = core::str::from_utf8(&bytes) else {
        return FALSE;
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
    args: PublicValue,
) -> Result<PublicValue, AmlError> {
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
        PublicValue::Buffer(crate::shared::shared_bytes(&uuid)),
        PublicValue::Integer(revision),
        PublicValue::Integer(function),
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
pub fn decode_value(bytes: &[u8]) -> Result<PublicValue, AmlError> {
    let _sync_scope = crate::sync::evaluation_scope()?;
    decode_object(bytes)?.snapshot()
}

fn decode_object(bytes: &[u8]) -> Result<Value, AmlError> {
    let mut state = EvalState::new(&[]);
    let mut cur = 0usize;
    let value = eval_term_arg(bytes, &mut cur, &mut state)?;
    state.budget.check_deadline()?;
    Ok(value)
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
    let _sync_scope = crate::sync::evaluation_scope()?;
    let mut state = EvalState::new(&[]);
    eval_term_arg(bytes, cur, &mut state).map(|_| ())
}

/// Evaluate a single deferred OpRegion operand or selected device's read-only
/// Name-assignment source, in its original lexical scope.
pub(crate) fn load_argument(bytes: &[u8], scope: &str) -> Result<PublicValue, AmlError> {
    let _sync_scope = crate::sync::evaluation_scope()?;
    let mut state = EvalState::with_scope(&[], scope);
    let mut cur = 0;
    let value = eval_term_arg(bytes, &mut cur, &mut state)?;
    if cur != bytes.len() {
        return Err(AmlError::OutOfPkg);
    }
    state.budget.check_deadline()?;
    value.snapshot()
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
    state.budget.step()?;
    let op = next_u8(buf, cur)?;
    match op {
        // ── Constants ──────────────────────────────────────────────────────
        ZERO_OP | ONE_OP | 0xFF /* ONES_OP */ => {
            // These are TermArgs consumed as stand-alone statements —
            // the value is discarded.
            *cur -= 1;
            eval_term_arg(buf, cur, state)?;
        }
        BYTE_PREFIX | WORD_PREFIX | DWORD_PREFIX | QWORD_PREFIX | STRING_PREFIX
        | INDEX_OP | REF_OF_OP | DEREF_OF_OP | SIZE_OF_OP | MID_OP | OBJECT_TYPE_OP | MATCH_OP => {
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
            // ACPICA dscontrol.c resolves frame-bound Local/Arg references
            // before teardown, but returns calculated Index references intact.
            let value = eval_term_arg_raw(buf, cur, state)?;
            let value = match value {
                Value::Reference(Reference::Byte(_, _) | Reference::Element(_, _)) => value,
                _ => value.resolve()?,
            };
            return Ok(Signal::Return(value));
        }

        // ── BreakOp / ContinueOp ──────────────────────────────────────────
        BREAK_OP    => return Ok(Signal::Break),
        CONTINUE_OP => return Ok(Signal::Continue),

        0x08 => { // Name: retain the complete evaluated data object.
            let path=read_name_string(buf,cur,&state.scope)?;
            let value=eval_term_arg(buf,cur,state)?;
            crate::define_name(&path,value.name_snapshot()?)?;
        }

        // ── StoreOp ───────────────────────────────────────────────────────
        STORE_OP => {
            let src = eval_term_arg_raw(buf, cur, state)?;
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
            write_super_name_back(name, r, state)?;
        }
        DECREMENT_OP => {
            let (old, name) = read_super_name_value(buf, cur, state)?;
            let r = Value::Integer(old.as_integer().wrapping_sub(1));
            write_super_name_back(name, r, state)?;
        }
        NOT_OP => {
            let a = eval_term_arg(buf, cur, state)?.as_integer();
            write_target(buf, cur, Value::Integer(!a), state)?;
        }

        // ── Conversion opcodes (audit #8) — operand TermArg, target ───
        TO_BUFFER_OP => {
            let src = eval_term_arg(buf, cur, state)?;
            write_target(buf, cur, Object::from_value(convert::to_buffer(&src.snapshot()?))?, state)?;
        }
        TO_INTEGER_OP => {
            let src = eval_term_arg(buf, cur, state)?;
            write_target(buf, cur, Object::from_value(convert::to_integer(&src.snapshot()?))?, state)?;
        }
        TO_DECIMAL_STRING_OP => {
            let src = eval_term_arg(buf, cur, state)?;
            write_target(buf, cur, Object::from_value(convert::to_decimal_string(&src.snapshot()?))?, state)?;
        }
        TO_HEX_STRING_OP => {
            let src = eval_term_arg(buf, cur, state)?;
            write_target(buf, cur, Object::from_value(convert::to_hex_string(&src.snapshot()?))?, state)?;
        }
        TO_STRING_OP => {
            // ToString(Buffer, Length, Target). Length is a TermArg
            // — `Ones` (u64::MAX) means "until NUL or end of buffer".
            let src = eval_term_arg(buf, cur, state)?;
            let len = eval_term_arg(buf, cur, state)?.as_integer();
            write_target(buf, cur, Object::from_value(convert::to_string(&src.snapshot()?, len))?, state)?;
        }
        CONCAT_OP => {
            // Concatenate(Source1, Source2, Target).
            let a = eval_term_arg(buf, cur, state)?;
            let b = eval_term_arg(buf, cur, state)?;
            write_target(buf, cur, Object::from_value(convert::concatenate(&a.snapshot()?, &b.snapshot()?))?, state)?;
        }

        0x84 => { // ConcatenateResTemplate
            let a=eval_term_arg(buf,cur,state)?;let b=eval_term_arg(buf,cur,state)?;
            let value=Object::from_value(convert::concatenate_resources(a.snapshot()?,b.snapshot()?)?)?;write_target(buf,cur,value,state)?;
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
            loop {
                // Re-evaluate predicate each iteration.
                // The predicate consumes the shared budget even for an empty
                // body. Exhaustion aborts the method, never acts as Break.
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
            let target = parse_named_path(buf, cur, state)?;
            let value  = eval_term_arg(buf, cur, state)?.as_integer();
            crate::sync::queue_notify(&target, value);
        }

        // ── Extended opcodes (0x5B prefix) ────────────────────────────────
        0x5B => {
            let ext = next_u8(buf, cur)?;
            match ext {
                // CondRefOf: 0x5B 0x12 NameString Target.
                // Returns Ones if the name resolves, Zero
                // otherwise; stores the actual named/slot reference into
                // Target only when the source exists. ACPI 6.5 §19.6.31.
                0x12 => { let _ = cond_ref_of(buf, cur, state)?; }
                // CreateField (variable-width): 0x5B 0x13
                // SourceBuf BitIndex NumBits NameString.
                0x13 => {
                    let source = read_field_source(buf, cur, state)?;
                    let bit_idx = eval_term_arg(buf, cur, state)?.as_integer();
                    let bit_len = eval_term_arg(buf, cur, state)?.as_integer();
                    let name = read_name_string(buf, cur, &state.scope)?;
                    create_buffer_field(&name, source, bit_idx, 1, bit_len, state)?;
                }
                // LoadTableOp: 0x5B 0x1F  six TermArgs.
                0x1F => {
                    let _ = load_ops::load_table(buf, cur, state)?;
                }
                // LoadOp: 0x5B 0x20  NameString  Target.
                0x20 => {
                    let _ = load_ops::load(buf, cur, state)?;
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
                    crate::sync::sleep(ms)?;
                }
                // AcquireOp: 0x5B 0x23  SuperName  u16-timeout
                0x23 => {
                    let name = parse_named_path(buf, cur, state)?;
                    let lo   = next_u8(buf, cur)? as u16;
                    let hi   = next_u8(buf, cur)? as u16;
                    let timeout = lo | (hi << 8);
                    // Result (0=acquired, 1=timeout) is discarded at
                    // statement level.
                    let _ = crate::sync::acquire_in_method(&name, timeout)?;
                }
                // SignalOp: 0x5B 0x24  SuperName
                0x24 => {
                    let name = parse_named_path(buf, cur, state)?;
                    crate::sync::signal(&name)?;
                }
                // WaitOp: 0x5B 0x25  SuperName  TermArg(timeout)
                0x25 => {
                    let name    = parse_named_path(buf, cur, state)?;
                    let timeout = eval_term_arg(buf, cur, state)?.as_integer();
                    // Result discarded at statement level.
                    let _ = crate::sync::wait(&name, timeout as u16)?;
                }
                // ResetOp: 0x5B 0x26  SuperName
                0x26 => {
                    let name = parse_named_path(buf, cur, state)?;
                    crate::sync::reset(&name)?;
                }
                // ReleaseOp: 0x5B 0x27  SuperName
                0x27 => {
                    let name = parse_named_path(buf, cur, state)?;
                    crate::sync::release_in_method(&name)?;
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
            let name = read_name_string(buf, cur, if relative {"\\"} else {&state.scope})?;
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
                        args.push(eval_term_arg_raw(buf, cur, state)?);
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
                    // `MethodCompletion::Void` is `Ok`.
                    evaluate_method_completion_with_depth(
                        &node.path,
                        &args,
                        state.call_depth,
                    )?;
                }
            }
        }

        // CreateXxxField — buffer field declarations (audit #9).
        // A NameString source naming a data object (`Name(BUFR,
        // Buffer() {...})` then `CreateWordField(BUFR, 8, IRQF)`)
        // registers a field bound to that path. Any other source —
        // Arg, Local, a method call, DerefOf, a literal — binds the
        // field to the Buffer object itself (`_OSC`'s
        // `CreateDWordField(Arg3, Zero, CDW1)`; see `read_field_source`).
        0x8D | 0x8C | 0x8B | 0x8A | 0x8F => {
            let source = read_field_source(buf, cur, state)?;
            let idx = eval_term_arg(buf, cur, state)?.as_integer();
            let name = read_name_string(buf, cur, &state.scope)?;
            // dsopcode.c::acpi_ds_init_buffer_field: CreateBitField takes
            // a bit index, the others a byte index.
            let (unit_bits, bit_length) = match op {
                0x8D => (1, 1),   // CreateBitField
                0x8C => (8, 8),   // CreateByteField
                0x8B => (8, 16),  // CreateWordField
                0x8A => (8, 32),  // CreateDWordField
                0x8F => (8, 64),  // CreateQWordField
                _ => unreachable!(),
            };
            create_buffer_field(&name, source, idx, unit_bits, bit_length, state)?;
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

fn read_buffer_source(buf: &[u8], cur: &mut usize, state: &EvalState) -> Result<AmlNode, AmlError> {
    let relative = !matches!(buf.get(*cur).copied(), Some(ROOT_CHAR | PARENT_PREFIX));
    let name = read_name_string(buf, cur, if relative { "\\" } else { &state.scope })?;
    let lookup = if relative {
        name.trim_start_matches('\\')
    } else {
        &name
    };
    resolve_name(lookup, &state.scope).ok_or(AmlError::NameNotFound)
}

/// The SourceBuf operand of CreateXxxField / CreateField.
enum FieldSource {
    /// A NameString naming a data object: the field follows that path.
    Named(crate::shared::SharedString),
    /// Any other TermArg: the field refers to this Buffer object.
    Object(Bytes),
}

/// Read a CreateXxxField / CreateField source operand.
///
/// ACPICA dsopcode.c::acpi_ds_eval_buffer_field_operands resolves the
/// operand to its object, and acpi_ds_init_buffer_field binds the field to
/// that object (`buffer_field.buffer_obj`) — the object an Arg or Local
/// holds, not a copy. exresop.c's ARGI_BUFFER converts an Integer or
/// String operand to a new Buffer first (exconvrt.c::acpi_ex_convert_to_buffer);
/// anything else is AE_AML_OPERAND_TYPE.
///
/// A NameString naming a data object keeps NARF's path binding, which
/// reaches the same canonical object (`named_object`). A name that resolves
/// to a Method is a call, so it evaluates as a TermArg with its arguments.
fn read_field_source(
    buf: &[u8],
    cur: &mut usize,
    state: &mut EvalState,
) -> Result<FieldSource, AmlError> {
    if buf.get(*cur).copied().is_some_and(is_name_lead) {
        let mut probe = *cur;
        let node = read_buffer_source(buf, &mut probe, state)?;
        if node.kind != NodeKind::Method {
            *cur = probe;
            return Ok(FieldSource::Named(node.path));
        }
    }
    let bytes = match eval_term_arg(buf, cur, state)? {
        Value::Buffer(bytes) => bytes,
        value @ (Value::Integer(_) | Value::String(_)) => {
            let PublicValue::Buffer(bytes) = convert::to_buffer(&value.snapshot()?) else {
                return Err(AmlError::TypeMismatch);
            };
            TcbArc::new(narf_lib::sync::IrqSafeSpinLock::new(
                bytes.into_iter().collect(),
            ))
        }
        _ => return Err(AmlError::TypeMismatch),
    };
    Ok(FieldSource::Object(bytes))
}

/// Create the BufferField `name` (dsopcode.c::acpi_ds_init_buffer_field).
///
/// A field over an unnamed Buffer object must fit that buffer: a zero
/// CreateField length is AE_AML_OPERAND_VALUE and a field past the end is
/// AE_AML_BUFFER_LIMIT, both `OperandValue` here (as Index past the end
/// is). The node lives until this method returns (`Temporaries`).
///
/// LINUX-GAP: the path-bound form still registers without these checks,
/// as it always has; ACPICA applies them to a named Buffer too.
fn create_buffer_field(
    name: &str,
    source: FieldSource,
    index: u64,
    unit_bits: u64,
    bit_length: u64,
    state: &mut EvalState,
) -> Result<(), AmlError> {
    match source {
        FieldSource::Named(path) => {
            let bit_offset = index.wrapping_mul(unit_bits);
            crate::register_buffer_field(name, &path, bit_offset, bit_length);
        }
        FieldSource::Object(bytes) => {
            let bit_offset = index.checked_mul(unit_bits).ok_or(AmlError::OperandValue)?;
            let end = bit_offset
                .checked_add(bit_length)
                .ok_or(AmlError::OperandValue)?;
            if bit_length == 0 || end > (bytes.lock().len() as u64).saturating_mul(8) {
                return Err(AmlError::OperandValue);
            }
            let frame = state.temporaries.frame;
            crate::register_bound_buffer_field(name, bytes, frame, bit_offset, bit_length)?;
            if !state.temporaries.paths.iter().any(|path| path == name) {
                state.temporaries.paths.push(TcbString::copy_from_str(name));
            }
        }
    }
    Ok(())
}

/// Read a BufferField node's value.
fn buffer_field_value(node: &AmlNode) -> Result<Value, AmlError> {
    match node.buffer_field.as_ref().and_then(|field| {
        crate::bound_field_buffer(field).map(|bytes| (bytes, field.bit_offset, field.bit_length))
    }) {
        Some((bytes, offset, length)) => read_bound_field(&bytes, offset, length),
        None => Ok(Value::Integer(crate::read_buffer_field(&node.path))),
    }
}

/// exfield.c::acpi_ex_read_data_from_field for a field over a Buffer
/// object: the field's bits of the buffer as it is now, as an Integer when
/// they fit one, else a Buffer.
///
/// LINUX-GAP: ACPICA also returns a CreateField field that would fit an
/// Integer as a Buffer (`is_create_field`); NARF returns an Integer up to
/// 64 bits for every Create opcode, as its path-bound fields do.
fn read_bound_field(bytes: &Bytes, bit_offset: u64, bit_length: u64) -> Result<Value, AmlError> {
    let out = {
        let bytes = bytes.lock();
        let end = bit_offset
            .checked_add(bit_length)
            .ok_or(AmlError::OperandValue)?;
        if end > (bytes.len() as u64).saturating_mul(8) {
            return Err(AmlError::OperandValue);
        }
        let (start, length) = (bit_offset as usize, bit_length as usize);
        let mut out = crate::shared::shared_vec_of(core::iter::repeat_n(0u8, length.div_ceil(8)));
        for (i, byte) in out.iter_mut().enumerate() {
            let bit = start + i * 8;
            let (index, shift) = (bit / 8, bit % 8);
            *byte = bytes[index] >> shift;
            if shift != 0 {
                if let Some(next) = bytes.get(index + 1) {
                    *byte |= next << (8 - shift);
                }
            }
        }
        if length % 8 != 0 {
            if let Some(last) = out.last_mut() {
                *last &= (1u8 << (length % 8)) - 1;
            }
        }
        out
    };
    Ok(if bit_length <= 64 {
        Value::Integer(
            out.iter()
                .enumerate()
                .fold(0, |value, (i, b)| value | (u64::from(*b) << (i * 8))),
        )
    } else {
        Value::buffer(out)
    })
}

/// exfield.c::acpi_ex_write_data_to_field → exfldio.c::acpi_ex_insert_into_field
/// for a field over a Buffer object: the source as bytes (an Integer LSB
/// first), truncated or zero-extended to the field, written into the buffer
/// in place. Bits outside the field keep their values.
fn write_bound_field(
    bytes: &Bytes,
    bit_offset: u64,
    bit_length: u64,
    value: Value,
) -> Result<(), AmlError> {
    // Copy the source before locking the destination: it may be the same
    // buffer (`Store(Arg3, CDW1)` with CDW1 over Arg3).
    let data = match value.resolve()? {
        Value::Integer(value) => value.to_le_bytes().to_vec(),
        Value::Buffer(source) | Value::String(source) => source.lock().as_slice().to_vec(),
        _ => return Err(AmlError::TypeMismatch),
    };
    let mut bytes = bytes.lock();
    let end = bit_offset
        .checked_add(bit_length)
        .ok_or(AmlError::OperandValue)?;
    if end > (bytes.len() as u64).saturating_mul(8) {
        return Err(AmlError::OperandValue);
    }
    for bit in 0..bit_length {
        let source = data
            .get((bit / 8) as usize)
            .map_or(0, |byte| (byte >> (bit % 8)) & 1);
        let dest = bit_offset + bit;
        let byte = &mut bytes[(dest / 8) as usize];
        let mask = 1u8 << (dest % 8);
        *byte = (*byte & !mask) | (source << (dest % 8));
    }
    Ok(())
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
    eval_term_arg_raw(buf, cur, state)?.resolve()
}

fn eval_term_arg_raw(
    buf: &[u8],
    cur: &mut usize,
    state: &mut EvalState,
) -> Result<Value, AmlError> {
    state.budget.step()?;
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
            let mut s = crate::shared::SharedString::new();
            loop {
                let c = next_u8(buf, cur)?;
                if c == 0 {
                    break;
                }
                s.push(c as char);
            }
            Value::string(s)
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
            let target = parse_target(buf, cur, state)?;
            match &target {
                // ACPICA exstore.c: a store to an SMBus/IPMI field yields
                // the bidirectional transfer buffer, so
                // `Store(Store(BUFF, FLD), BUFF)` reads the status back.
                Target::Reference(Reference::Named(path))
                    if crate::oregion::is_serial_field(path.as_str()) =>
                {
                    Value::buffer(write_serial_field(path.as_str(), src)?)
                }
                _ => {
                    let r = src.clone();
                    store_target(target, src, state)?;
                    r
                }
            }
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
            write_super_name_back(name, r.clone(), state)?;
            r
        }
        DECREMENT_OP => {
            let (old, name) = read_super_name_value(buf, cur, state)?;
            let r = Value::Integer(old.as_integer().wrapping_sub(1));
            write_super_name_back(name, r.clone(), state)?;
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
            let r = Object::from_value(convert::to_buffer(&src.snapshot()?))?;
            write_target(buf, cur, r.clone(), state)?;
            r
        }
        TO_INTEGER_OP => {
            let src = eval_term_arg(buf, cur, state)?;
            let r = Object::from_value(convert::to_integer(&src.snapshot()?))?;
            write_target(buf, cur, r.clone(), state)?;
            r
        }
        TO_DECIMAL_STRING_OP => {
            let src = eval_term_arg(buf, cur, state)?;
            let r = Object::from_value(convert::to_decimal_string(&src.snapshot()?))?;
            write_target(buf, cur, r.clone(), state)?;
            r
        }
        TO_HEX_STRING_OP => {
            let src = eval_term_arg(buf, cur, state)?;
            let r = Object::from_value(convert::to_hex_string(&src.snapshot()?))?;
            write_target(buf, cur, r.clone(), state)?;
            r
        }
        TO_STRING_OP => {
            let src = eval_term_arg(buf, cur, state)?;
            let len = eval_term_arg(buf, cur, state)?.as_integer();
            let r = Object::from_value(convert::to_string(&src.snapshot()?, len))?;
            write_target(buf, cur, r.clone(), state)?;
            r
        }
        CONCAT_OP => {
            let a = eval_term_arg(buf, cur, state)?;
            let b = eval_term_arg(buf, cur, state)?;
            let r = Object::from_value(convert::concatenate(&a.snapshot()?, &b.snapshot()?))?;
            write_target(buf, cur, r.clone(), state)?;
            r
        }

        0x84 => {
            let a = eval_term_arg(buf, cur, state)?;
            let b = eval_term_arg(buf, cur, state)?;
            let value = Object::from_value(convert::concatenate_resources(
                a.snapshot()?,
                b.snapshot()?,
            )?)?;
            write_target(buf, cur, value.clone(), state)?;
            value
        }

        // Audit #8 — reference / index / size opcodes.
        INDEX_OP => {
            let source = eval_term_arg(buf, cur, state)?;
            let index = eval_term_arg(buf, cur, state)?.as_integer();
            // Consume the full Target before reporting an index/type error.
            let target = parse_target(buf, cur, state)?;
            let index = usize::try_from(index).map_err(|_| AmlError::OperandValue)?;
            let value = Value::Reference(source.index(index)?);
            store_target(target, value.clone(), state)?;
            value
        }
        DEREF_OF_OP => match eval_term_arg_raw(buf, cur, state)? {
            Value::Reference(reference) => reference.read()?.resolve()?,
            Value::String(bytes) => {
                let text = String::from_utf8(bytes.lock().as_slice().to_vec())
                    .map_err(|_| AmlError::TypeMismatch)?;
                let node = resolve_name(&text, &state.scope).ok_or(AmlError::NameNotFound)?;
                named_object(&node.path)?
            }
            _ => return Err(AmlError::TypeMismatch),
        },
        SIZE_OF_OP => {
            // SizeOf(obj). Buffer → byte count; String → char
            // count (excludes NUL); Package → element count.
            let v = eval_term_arg(buf, cur, state)?;
            Value::Integer(match v {
                Value::Buffer(b) => b.lock().len() as u64,
                Value::String(s) => s.lock().len() as u64,
                Value::Package(p) => p.lock().len() as u64,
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
                    let b = b.lock();
                    let start = idx.min(b.len());
                    let end = start.saturating_add(len).min(b.len());
                    Value::buffer(crate::shared::shared_bytes(&b[start..end]))
                }
                Value::String(s) => {
                    let bytes = s.lock();
                    let start = idx.min(bytes.len());
                    let end = start.saturating_add(len).min(bytes.len());
                    Value::string(crate::shared::SharedString::from_utf8_lossy(
                        &bytes[start..end],
                    ))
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
            let v = eval_term_arg_raw(buf, cur, state)?.resolve_for_type()?;
            Value::Integer(match v {
                Value::Uninitialized => 0,
                Value::Integer(_) => 1,
                Value::String(_) => 2,
                Value::Buffer(_) => 3,
                Value::Package(_) => 4,
                Value::Reference(_) => unreachable!("operand resolved"),
            })
        }
        REF_OF_OP => Value::Reference(parse_reference(buf, cur, state)?),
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
                Value::Package(items) => items.lock().clone(),
                _ => narf_lib::tcb_arena::TcbVec::new(),
            };
            let mut found = u64::MAX;
            for (i, elem) in items.iter().enumerate().skip(start) {
                if convert::match_check(&elem.snapshot()?, op1, &m1.snapshot()?)
                    && convert::match_check(&elem.snapshot()?, op2, &m2.snapshot()?)
                {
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
            Value::Integer(if convert::values_equal(&a.snapshot()?, &b.snapshot()?) {
                1
            } else {
                0
            })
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
            Value::Integer(
                if convert::values_cmp(&a.snapshot()?, &b.snapshot()?)
                    == core::cmp::Ordering::Greater
                {
                    1
                } else {
                    0
                },
            )
        }
        LLESS_OP => {
            // ACPI 6.5 §19.6.88, same shape as LGreater.
            let a = eval_term_arg(buf, cur, state)?;
            let b = eval_term_arg(buf, cur, state)?;
            Value::Integer(
                if convert::values_cmp(&a.snapshot()?, &b.snapshot()?) == core::cmp::Ordering::Less
                {
                    1
                } else {
                    0
                },
            )
        }

        // ACPICA allocates max(declared size, initializer bytes), zero-filled.
        BUFFER_OP => {
            // SEC-F4 (#1291): clamp pkg_end to the enclosing buffer
            // end so a lying PkgLength cannot inflate the initializer
            // past the bytes actually present. No-op when the length
            // is honest. (PackageOp keeps the strict end check in
            // `read_data_pkg_end`: a lying package length is a hard
            // `Truncated`, per `declared_extents`.)
            let pkg_start = *cur;
            let pkg_len = read_pkg_length(buf, cur)?;
            let pkg_end = pkg_start.saturating_add(pkg_len).min(buf.len());
            let size = eval_term_arg(&buf[..pkg_end], cur, state)?.as_integer();
            let size = usize::try_from(size).map_err(|_| AmlError::ExecutionLimit)?;
            let initializer = &buf[*cur..pkg_end];
            let length = size.max(initializer.len());
            if length > MAX_BUFFER_BYTES {
                return Err(AmlError::ExecutionLimit);
            }
            let mut data = crate::shared::shared_vec();
            data.try_reserve_exact(length)
                .map_err(|_| AmlError::ExecutionLimit)?;
            data.extend_from_slice(initializer);
            data.resize(length, 0);
            *cur = pkg_end;
            Value::buffer(data)
        }

        // Both Package forms retain their declared slots. Missing initializer
        // elements are NULL, not integer zero; Index Store can initialize them.
        PACKAGE_OP | VAR_PACKAGE_OP => {
            let pkg_end = read_data_pkg_end(buf, cur)?;
            let count = if op == PACKAGE_OP {
                u64::from(next_u8(&buf[..pkg_end], cur)?)
            } else {
                eval_term_arg(&buf[..pkg_end], cur, state)?.as_integer()
            };
            let count = usize::try_from(count).map_err(|_| AmlError::ExecutionLimit)?;
            if count > MAX_PACKAGE_ELEMENTS {
                return Err(AmlError::ExecutionLimit);
            }
            let mut items = crate::shared::shared_vec();
            items
                .try_reserve_exact(count)
                .map_err(|_| AmlError::ExecutionLimit)?;
            while *cur < pkg_end && items.len() < count {
                items.push(eval_term_arg(&buf[..pkg_end], cur, state)?);
            }
            items.resize(count, Value::Uninitialized);
            // ACPICA truncates an initializer list longer than NumElements.
            *cur = pkg_end;
            Value::package(items)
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
            let name = read_name_string(buf, cur, if relative { "\\" } else { &state.scope })?;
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
            if let Some(node) = resolved.as_ref() {
                if let Some(value) = crate::load::osi_constant(node)? {
                    return Ok(Value::Integer(value));
                }
            }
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
                            args.push(eval_term_arg_raw(buf, cur, state)?);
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
                    crate::NodeKind::BufferField => buffer_field_value(&node)?,
                    // Field read (audit #2/#3 sister of write).
                    // Routes through oregion::read_field so the
                    // returned value reflects current hardware
                    // state, not the namespace cache. A failed
                    // read fails closed (`FieldAccess`) instead of
                    // the pre-existing `unwrap_or(0)`, which made
                    // a dead field indistinguishable from a live
                    // zero.
                    crate::NodeKind::Field => Object::from_value(
                        crate::oregion::read_field_value(&node.path).map_err(AmlError::from)?,
                    )?,
                    _ => {
                        if node.value.is_none() {
                            Value::Integer(0)
                        } else {
                            named_object(&node.path)?
                        }
                    }
                },
                // The name resolved to no node at all — the #2673
                // shape (`Return (RBUF)` missing and silently
                // reading as zero). Fail closed.
                None => return Err(AmlError::NameNotFound),
            }
        }

        // ── NotifyOp (0x86) as TermArg ────────────────────────────────────
        0x86 => {
            let target = parse_named_path(buf, cur, state)?;
            let value = eval_term_arg(buf, cur, state)?.as_integer();
            crate::sync::queue_notify(&target, value);
            Value::Integer(0)
        }

        // ── Extended opcodes (0x5B prefix) as TermArg ─────────────────────
        0x5B => {
            let ext = next_u8(buf, cur)?;
            match ext {
                0x12 => cond_ref_of(buf, cur, state)?,
                // LoadTableOp / LoadOp: Ones on success.
                0x1F => load_ops::load_table(buf, cur, state)?,
                0x20 => load_ops::load(buf, cur, state)?,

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
                    crate::sync::sleep(ms)?;
                    Value::Integer(0)
                }
                // AcquireOp: 0x5B 0x23  SuperName  u16-timeout
                // Returns Integer(0) = acquired, Integer(1) = timeout (ACPI spec).
                0x23 => {
                    let name = parse_named_path(buf, cur, state)?;
                    let lo = next_u8(buf, cur)? as u16;
                    let hi = next_u8(buf, cur)? as u16;
                    let timeout = lo | (hi << 8);
                    match crate::sync::acquire_in_method(&name, timeout)? {
                        true => Value::Integer(0),  // acquired
                        false => Value::Integer(1), // timeout
                    }
                }
                // SignalOp: 0x5B 0x24  SuperName
                0x24 => {
                    let name = parse_named_path(buf, cur, state)?;
                    crate::sync::signal(&name)?;
                    Value::Integer(0)
                }
                // WaitOp: 0x5B 0x25  SuperName  TermArg(timeout)
                // Returns Integer(0) = signaled, Integer(1) = timeout (ACPI spec).
                0x25 => {
                    let name = parse_named_path(buf, cur, state)?;
                    let timeout = eval_term_arg(buf, cur, state)?.as_integer();
                    match crate::sync::wait(&name, timeout as u16)? {
                        true => Value::Integer(0),  // signaled
                        false => Value::Integer(1), // timeout
                    }
                }
                // ResetOp: 0x5B 0x26  SuperName
                0x26 => {
                    let name = parse_named_path(buf, cur, state)?;
                    crate::sync::reset(&name)?;
                    Value::Integer(0)
                }
                // ReleaseOp: 0x5B 0x27  SuperName
                0x27 => {
                    let name = parse_named_path(buf, cur, state)?;
                    crate::sync::release_in_method(&name)?;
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

#[derive(Clone, Debug)]
enum Target {
    Null,
    Local(usize),
    Arg(usize),
    Reference(Reference),
}

fn parse_named_path(
    buf: &[u8],
    cur: &mut usize,
    state: &EvalState,
) -> Result<crate::shared::SharedString, AmlError> {
    let relative = !matches!(buf.get(*cur).copied(), Some(ROOT_CHAR | PARENT_PREFIX));
    let name = read_name_string(buf, cur, if relative { "\\" } else { &state.scope })?;
    let lookup = if relative {
        name.trim_start_matches('\\')
    } else {
        &name
    };
    resolve_name(lookup, &state.scope)
        .map(|node| node.path)
        .ok_or(AmlError::NameNotFound)
}

fn parse_reference(
    buf: &[u8],
    cur: &mut usize,
    state: &mut EvalState,
) -> Result<Reference, AmlError> {
    let op = *buf.get(*cur).ok_or(AmlError::Truncated)?;
    match op {
        0x60..=0x67 => {
            *cur += 1;
            Ok(Reference::Slot(TcbArc::downgrade(
                &state.locals[usize::from(op - 0x60)],
            )))
        }
        0x68..=0x6e => {
            *cur += 1;
            let slot = state
                .args
                .get(usize::from(op - 0x68))
                .ok_or(AmlError::OperandValue)?;
            Ok(Reference::Slot(TcbArc::downgrade(slot)))
        }
        op if is_name_lead(op) => Ok(Reference::Named(TcbString::copy_from_str(
            &parse_named_path(buf, cur, state)?,
        ))),
        _ => Err(AmlError::UnsupportedOpcode),
    }
}

fn parse_target(buf: &[u8], cur: &mut usize, state: &mut EvalState) -> Result<Target, AmlError> {
    let op = next_u8(buf, cur)?;
    Ok(match op {
        0 => Target::Null,
        0x60..=0x67 => Target::Local(usize::from(op - 0x60)),
        0x68..=0x6e => Target::Arg(usize::from(op - 0x68)),
        INDEX_OP => {
            *cur -= 1;
            match eval_term_arg_raw(buf, cur, state)? {
                Value::Reference(reference) => Target::Reference(reference),
                _ => return Err(AmlError::TypeMismatch),
            }
        }
        DEREF_OF_OP => match eval_term_arg_raw(buf, cur, state)? {
            Value::Reference(reference) => Target::Reference(reference),
            _ => return Err(AmlError::TypeMismatch),
        },
        0x5b if next_u8(buf, cur)? == 0x31 => Target::Null, // Debug object.
        op if is_name_lead(op) => {
            *cur -= 1;
            Target::Reference(Reference::Named(TcbString::copy_from_str(
                &parse_named_path(buf, cur, state)?,
            )))
        }
        _ => return Err(AmlError::UnsupportedOpcode),
    })
}

fn store_target(target: Target, value: Value, state: &mut EvalState) -> Result<(), AmlError> {
    match target {
        Target::Null => Ok(()),
        Target::Local(index) => {
            state.set_local(index, value.copy_for_local()?);
            Ok(())
        }
        Target::Arg(index) => state.set_arg(index, value),
        Target::Reference(reference) => reference.write(value),
    }
}

fn read_super_name_value(
    buf: &[u8],
    cur: &mut usize,
    state: &mut EvalState,
) -> Result<(Value, Target), AmlError> {
    let target = parse_target(buf, cur, state)?;
    let value = match &target {
        Target::Null => Value::Integer(0),
        Target::Local(index) => state.local(*index).resolve()?,
        Target::Arg(index) => state.arg(*index).resolve()?,
        Target::Reference(reference) => reference.read()?.resolve()?,
    };
    Ok((value, target))
}

fn write_super_name_back(
    target: Target,
    value: Value,
    state: &mut EvalState,
) -> Result<(), AmlError> {
    store_target(target, value, state)
}

fn write_target(
    buf: &[u8],
    cur: &mut usize,
    value: Value,
    state: &mut EvalState,
) -> Result<(), AmlError> {
    let target = parse_target(buf, cur, state)?;
    store_target(target, value, state)
}

/// Obtain the namespace's canonical mutable data object. Decode without its
/// lock, then publish only if the declaration is still the one decoded. The
/// cache is owned by Namespace and travels with namespace rebuild/test scopes.
fn named_object(path: &str) -> Result<Value, AmlError> {
    for _ in 0..crate::MAX_EVAL_NESTING {
        let node = {
            let ns = crate::NAMESPACE.lock();
            if let Some(value) = ns.live_get(path) {
                return Ok(value.clone());
            }
            ns.nodes
                .iter()
                .find(|node| node.path.as_str() == path)
                .map(|node| node.snapshot())
                .ok_or(AmlError::NameNotFound)?
        };
        let value = match node.kind {
            NodeKind::Field => {
                return Object::from_value(
                    crate::oregion::read_field_value(path).map_err(AmlError::from)?,
                )
            }
            NodeKind::BufferField => return buffer_field_value(&node),
            _ => name_value_to_value(node.value.clone().ok_or(AmlError::TypeMismatch)?)?,
        };
        let mut ns = crate::NAMESPACE.lock();
        if !ns.nodes.iter().any(|current| {
            current.path.as_str() == path
                && current.value.as_ref().map(|v| v.snapshot()) == node.value
        }) {
            continue;
        }
        return Ok(ns.live_values.get_or_insert(path.into(), value));
    }
    Err(AmlError::RecursionDepthExceeded)
}

fn store_named_object(path: &str, value: Value) -> Result<(), AmlError> {
    let node = crate::find_node(path).ok_or(AmlError::NameNotFound)?;
    match node.kind {
        NodeKind::Field if crate::oregion::is_serial_field(path) => {
            write_serial_field(path, value).map(|_| ())
        }
        NodeKind::Field if crate::oregion::is_pcc_field(path) => {
            let bytes = match value.resolve()?.snapshot()? {
                PublicValue::Integer(v) => crate::shared::shared_bytes(&v.to_le_bytes()),
                PublicValue::Buffer(b) => b,
                PublicValue::String(s) => s.into_bytes(),
                _ => return Err(AmlError::TypeMismatch),
            };
            crate::oregion::write_pcc_field(path, &bytes)
                .ok_or(AmlError::TypeMismatch)?
                .map_err(AmlError::from)
        }
        NodeKind::Field => {
            crate::oregion::write_field(path, value.resolve()?.as_integer()).map_err(AmlError::from)
        }
        NodeKind::BufferField => {
            let field = node.buffer_field.ok_or(AmlError::TypeMismatch)?;
            if let Some(bytes) = crate::bound_field_buffer(&field) {
                return write_bound_field(&bytes, field.bit_offset, field.bit_length, value);
            }
            store_named_buffer_field(
                &field.source_path,
                field.bit_offset,
                field.bit_length,
                value.resolve()?.as_integer(),
            )
        }
        NodeKind::Name => store_named_data(path, value),
        _ => Err(AmlError::TypeMismatch),
    }
}

/// Write an SMBus/IPMI field (ACPICA `acpi_ex_write_serial_bus`): the
/// source must be a Buffer; the result is the transfer buffer the region
/// handler filled in.
fn write_serial_field(path: &str, value: Value) -> Result<crate::shared::SharedVec<u8>, AmlError> {
    let PublicValue::Buffer(bytes) = value.resolve()?.snapshot()? else {
        return Err(AmlError::TypeMismatch);
    };
    crate::oregion::write_serial_field(path, &bytes)
        .ok_or(AmlError::TypeMismatch)?
        .map_err(AmlError::from)
}

fn store_named_data(path: &str, source: Value) -> Result<(), AmlError> {
    let destination = named_object(path)?;
    let source_object = source.resolve()?;
    if matches!(destination, Value::Package(_)) {
        return if matches!(source_object, Value::Package(_)) {
            replace_named_object(path, source_object.copy_for_local()?)
        } else {
            Err(AmlError::TypeMismatch)
        };
    }
    let source = source_object.snapshot()?;
    match destination {
        Value::Buffer(bytes) => {
            if matches!(source, PublicValue::Package(_)) {
                return Err(AmlError::TypeMismatch);
            }
            let PublicValue::Buffer(source) = convert::to_buffer(&source) else {
                return Err(AmlError::TypeMismatch);
            };
            let mut destination = bytes.lock();
            // ACPICA exstorob.c: nonempty Buffer retains its length. A short
            // source zero-fills the remainder; an oversized source truncates.
            if destination.is_empty() {
                *destination = source.into_iter().collect();
            } else {
                destination.fill(0);
                let count = destination.len().min(source.len());
                destination[..count].copy_from_slice(&source[..count]);
            }
            Ok(())
        }
        Value::String(bytes) => {
            use core::fmt::Write as _;
            let source = match source {
                PublicValue::String(string) => string.into_bytes(),
                PublicValue::Integer(integer) => {
                    crate::shared::SharedString::from(alloc::format!("{integer:016X}")).into_bytes()
                }
                PublicValue::Buffer(buffer) => {
                    let mut text = crate::shared::SharedString::new();
                    for (index, byte) in buffer.iter().enumerate() {
                        if index != 0 {
                            text.push(' ');
                        }
                        let _ = write!(text, "0x{byte:02X}");
                    }
                    text.into_bytes()
                }
                PublicValue::Package(_) => return Err(AmlError::TypeMismatch),
            };
            *bytes.lock() = source.into_iter().collect();
            Ok(())
        }
        Value::Integer(_) => {
            let integer = match source {
                PublicValue::Integer(integer) => integer,
                PublicValue::Buffer(buffer) => PublicValue::Buffer(buffer).as_integer(),
                PublicValue::String(string) => {
                    let text = string.trim_start();
                    let text = text
                        .strip_prefix("0x")
                        .or_else(|| text.strip_prefix("0X"))
                        .unwrap_or(text);
                    let mut value = 0u64;
                    for digit in text.chars().map_while(|digit| digit.to_digit(16)) {
                        value = value
                            .checked_mul(16)
                            .and_then(|value| value.checked_add(u64::from(digit)))
                            .ok_or(AmlError::OperandValue)?;
                    }
                    value
                }
                PublicValue::Package(_) => return Err(AmlError::TypeMismatch),
            };
            update_node_value(path, Value::Integer(integer))
        }
        Value::Uninitialized => replace_named_object(path, source_object.copy_for_local()?),
        Value::Package(_) => unreachable!("package handled before public snapshot"),
        Value::Reference(_) => Err(AmlError::TypeMismatch),
    }
}

fn replace_named_object(path: &str, value: Value) -> Result<(), AmlError> {
    let snapshot = value.name_snapshot()?;
    let mut ns = crate::NAMESPACE.lock();
    {
        let node = ns
            .nodes
            .iter_mut()
            .find(|node| node.path.as_str() == path)
            .ok_or(AmlError::NameNotFound)?;
        if node.kind != NodeKind::Name {
            return Err(AmlError::TypeMismatch);
        }
        node.value = Some(crate::StoredNameValue::from_snapshot(&snapshot));
    }
    ns.live_insert(path, value);
    Ok(())
}

fn cond_ref_of(buf: &[u8], cur: &mut usize, state: &mut EvalState) -> Result<Value, AmlError> {
    let reference = parse_reference(buf, cur, state);
    let target = parse_target(buf, cur, state)?;
    match reference {
        Ok(reference) => {
            store_target(target, Value::Reference(reference), state)?;
            Ok(Value::Integer(u64::MAX))
        }
        Err(AmlError::NameNotFound) => Ok(Value::Integer(0)),
        Err(error) => Err(error),
    }
}

pub(crate) fn named_buffer(path: &str) -> Result<crate::shared::SharedVec<u8>, AmlError> {
    let _sync_scope = crate::sync::evaluation_scope()?;
    match named_object(path)?.resolve()? {
        Value::Buffer(bytes) => Ok(crate::shared::shared_bytes(&bytes.lock())),
        _ => Err(AmlError::TypeMismatch),
    }
}

pub(crate) fn store_named_buffer_field(
    path: &str,
    offset: u64,
    length: u64,
    value: u64,
) -> Result<(), AmlError> {
    let _sync_scope = crate::sync::evaluation_scope()?;
    if length > 64 {
        return Err(AmlError::OperandValue);
    }
    let Value::Buffer(bytes) = named_object(path)?.resolve()? else {
        return Err(AmlError::TypeMismatch);
    };
    let end = offset.checked_add(length).ok_or(AmlError::OperandValue)?;
    let mut bytes = bytes.lock();
    if end > (bytes.len() as u64).saturating_mul(8) {
        return Err(AmlError::OperandValue);
    }
    for bit in 0..length {
        let dest = offset + bit;
        let byte = &mut bytes[(dest / 8) as usize];
        let mask = 1 << (dest % 8);
        *byte = (*byte & !mask) | (((value >> bit) as u8 & 1) << (dest % 8));
    }
    Ok(())
}

/// Convert a fully initialized public snapshot for the separate strict
/// evaluator. The compatibility evaluator uses Object::name_snapshot instead,
/// so its uninitialized package slots are retained, never coerced to zero.
fn value_to_name_value(value: PublicValue) -> NameValue {
    match value {
        PublicValue::Integer(value) => NameValue::Integer(value),
        PublicValue::String(value) => NameValue::String(value),
        PublicValue::Buffer(value) => NameValue::Buffer(value),
        PublicValue::Package(values) => NameValue::Package(crate::shared::shared_vec_of(
            values.into_iter().map(value_to_name_value),
        )),
    }
}

/// Convert a stored [`NameValue`] back into a live evaluator
/// [`Value`]. `Unparsed`
/// bodies — reachable for statically parsed names and package
/// elements — decode from the AML store, mirroring the top-level
/// name read in `eval_term_arg`.
///
/// NOTE (SEC-F1, #1289): this recurses over nested `Package`
/// elements with no independent gauge. That is bounded by
/// construction, not by luck: every stored `Package` is built
/// either by the evaluator's `PackageOp` arm (nested through the
/// `eval_term_arg` gauge, so at most `MAX_EVAL_NESTING` deep)
/// or by `Object::name_snapshot` from an already-evaluated object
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
        NameValue::Uninitialized => Ok(Value::Uninitialized),
        NameValue::Integer(v) => Ok(Value::Integer(v)),
        NameValue::String(s) => Ok(Value::string(s)),
        NameValue::Buffer(b) => Ok(Value::buffer(b)),
        NameValue::Package(p) => {
            let mut out = crate::shared::shared_vec();
            for item in p {
                out.push(name_value_to_value(item)?);
            }
            Ok(Value::package(out))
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
                decode_object(&body)
            }
        }
        NameValue::Unparsed { .. } => Err(AmlError::Truncated),
    }
}

/// Update a `Name` node's value in the global namespace.
fn update_node_value(path: &str, value: Value) -> Result<(), AmlError> {
    crate::update_name_value(path, value.name_snapshot()?);
    Ok(())
}

// Per-object allocation limits are NARF resource policy, not ACPICA limits.
// Declared extents are independent of initializer size, so byte-input clamps
// cannot bound these allocations. Never truncate a requested size to a budget.
const MAX_BUFFER_BYTES: usize = 64 * 1024;
const MAX_PACKAGE_ELEMENTS: usize = 4096;

fn read_data_pkg_end(buf: &[u8], cur: &mut usize) -> Result<usize, AmlError> {
    let start = *cur;
    let length = read_pkg_length(buf, cur)?;
    let end = start.checked_add(length).ok_or(AmlError::Truncated)?;
    if end < *cur || end > buf.len() {
        return Err(AmlError::Truncated);
    }
    Ok(end)
}

// ── Low-level helpers ─────────────────────────────────────────────────────────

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

#[cfg(feature = "kernel-test")]
#[path = "eval_reference_tests.rs"]
mod reference_tests;
