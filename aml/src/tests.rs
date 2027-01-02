// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Per-crate smoke tests for `narf-aml`.
//!
//! Migrated from `narf-verification`'s mega-lib. Tests register
//! under the `aml` subsystem so the runner groups output
//! appropriately.
//!
//! Linux reference: b90c984d615e8ce2af96f5b1411a962d83fed2ad,
//! drivers/acpi/acpica/{dspkginit.c,exoparg1.c}: error reporting retains
//! AE_AML_UNINITIALIZED_ELEMENT distinctly from a valid integer zero.

extern crate alloc;

use narf_kernel_test::{kernel_test_in, TestResult};

#[cfg(feature = "kernel-test")]
fn processor_identity_retained() -> TestResult {
    // SAFETY: the kernel test runner serializes namespace fixtures.
    let _scope = unsafe { crate::__test_namespace_scope() };
    let body = [0x5b, 0x83, 11, b'C', b'P', b'U', b'7', 42, 0, 0, 0, 0, 0];
    if crate::__parse_body_for_test(&body, "\\").is_err() {
        return TestResult::Fail("Processor fixture parse");
    }
    let Some(node) = crate::find_node("\\CPU7") else {
        return TestResult::Fail("Processor missing");
    };
    if node.processor_id != Some(42) || node.kind != crate::NodeKind::Processor {
        return TestResult::Fail("Processor ProcID discarded");
    }
    let mut truncated = body;
    truncated[2] = 5;
    truncated[6] = b'8';
    // Namespace parsing skips malformed objects without rejecting the table.
    if !matches!(crate::__parse_body_for_test(&truncated, "\\"), Ok(0))
        || crate::find_node("\\CPU8").is_some()
    {
        return TestResult::Fail("truncated Processor registered a namespace node");
    }
    TestResult::Pass
}
#[cfg(feature = "kernel-test")]
kernel_test_in!("aml/processor", processor_identity_retained);

#[cfg(target_arch = "x86_64")]
fn smoke_aml_namespace_built_at_boot() -> TestResult {
    // Boot built the namespace from DSDT + SSDTs. QEMU q35 ships a
    // substantial table set. Other tests in the harness mutate the
    // live namespace (synthetic-body parsing, __reset_for_test calls),
    // so we consult the boot-time snapshot captured by frame/main.rs
    // immediately after the first parse_namespace.
    let (n, d) = crate::boot_snapshot();
    if n == 0 {
        return TestResult::Fail("boot snapshot wasn't captured");
    }
    if d < 4 {
        return TestResult::Fail("expected >=4 devices at boot");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("aml", smoke_aml_namespace_built_at_boot);

fn smoke_aml_synthetic_scope_and_name() -> TestResult {
    // Synthetic AML body: Scope(\X) { Name(_HID, 0x12345678) }.
    // ScopeOp(0x10), PkgLength, NameString(\X), TermList:
    //   NameOp(0x08), NameString(_HID), DWordPrefix, 0x78 0x56 0x34 0x12.
    crate::__reset_for_test();

    let mut body: alloc::vec::Vec<u8> = alloc::vec::Vec::new();
    body.push(0x10); // ScopeOp
                     // We'll patch PkgLength after building the body.
    let pkg_len_pos = body.len();
    body.push(0); // placeholder
                  // NameString: \X___ (root + 1 seg, name "X" padded to 4 chars).
    body.push(b'\\');
    body.extend_from_slice(b"X___");
    // Body inside scope: Name(_HID, DWord 0x12345678)
    body.push(0x08); // NameOp
    body.extend_from_slice(b"_HID");
    body.push(0x0C); // DWord prefix
    body.extend_from_slice(&0x12345678u32.to_le_bytes());

    // Pkg length covers from pkg_len_pos to end of body (NOT
    // including ScopeOp byte). Single-byte form supports up to
    // 0x3F bytes — easily fits.
    let pkg_total = body.len() - pkg_len_pos;
    body[pkg_len_pos] = pkg_total as u8;

    let n = match crate::__parse_body_for_test(&body, "\\") {
        Ok(n) => n,
        Err(e) => {
            return TestResult::Fail(match e {
                crate::AmlError::Truncated => "truncated",
                crate::AmlError::BadPkgLength => "bad pkglen",
                crate::AmlError::OutOfPkg => "out of pkg",
                crate::AmlError::Acpi(_) => "acpi err",
                crate::AmlError::BadNameSegment => "bad nameseg",
                crate::AmlError::NoDsdt => "no dsdt",
                crate::AmlError::AmlStoreFull => "aml store full",
                crate::AmlError::MethodNotFound => "method not found",
                crate::AmlError::RecursionDepthExceeded => "recursion depth exceeded",
                crate::AmlError::OperandValue => "stall operand too large",
                crate::AmlError::UninitializedElement => "uninitialized package element",
                crate::AmlError::ExecutionLimit => "execution resource limit",
                crate::AmlError::InterpreterTimeout => "interpreter contention timeout",
                crate::AmlError::UnsupportedOpcode => "unsupported opcode",
                crate::AmlError::NoReturnValue => "no return value",
                crate::AmlError::FieldAccess => "field access failed",
                crate::AmlError::NameNotFound => "name not found",
                crate::AmlError::TypeMismatch => "type mismatch",
                crate::AmlError::TableLoad => "table load refused",
                crate::AmlError::Timeout => "timed out",
                crate::AmlError::MutexOrder => "mutex order",
            })
        }
    };
    if n != 2 {
        return TestResult::Fail("expected 2 nodes (Scope + Name)");
    }

    let scope = match crate::find_node("\\X") {
        Some(s) => s,
        None => return TestResult::Fail("Scope \\X missing"),
    };
    if scope.kind != crate::NodeKind::Scope {
        return TestResult::Fail("Scope kind wrong");
    }

    let hid = match crate::find_node("\\X._HID") {
        Some(n) => n,
        None => return TestResult::Fail("\\X._HID missing"),
    };
    match hid.value {
        Some(crate::NameValue::Integer(0x12345678)) => {}
        _ => return TestResult::Fail("_HID value didn't decode"),
    }
    TestResult::Pass
}
kernel_test_in!("aml", smoke_aml_synthetic_scope_and_name);

fn smoke_aml_synthetic_method_skipped() -> TestResult {
    // Method(\Y, 0) { Return(One) }. Verify Method is registered as
    // a node, body offset/length recorded, and the sentinel Return
    // op (0xA4 0x01) inside the body isn't treated as a top-level
    // declaration.
    crate::__reset_for_test();

    let mut body: alloc::vec::Vec<u8> = alloc::vec::Vec::new();
    body.push(0x14); // MethodOp
    let pkg_len_pos = body.len();
    body.push(0);
    body.push(b'\\');
    body.extend_from_slice(b"Y___");
    body.push(0); // method flags: 0 args
    body.push(0xA4); // ReturnOp
    body.push(0x01); // OneOp
    let pkg_total = body.len() - pkg_len_pos;
    body[pkg_len_pos] = pkg_total as u8;

    let n = match crate::__parse_body_for_test(&body, "\\") {
        Ok(n) => n,
        Err(_) => return TestResult::Fail("parse failed"),
    };
    if n != 1 {
        return TestResult::Fail("expected exactly 1 Method node");
    }
    let m = match crate::find_node("\\Y") {
        Some(m) => m,
        None => return TestResult::Fail("Method \\Y missing"),
    };
    if m.kind != crate::NodeKind::Method {
        return TestResult::Fail("kind wasn't Method");
    }
    if m.method_body.1 == 0 {
        return TestResult::Fail("method body length not recorded");
    }
    TestResult::Pass
}
kernel_test_in!("aml", smoke_aml_synthetic_method_skipped);

// ── AML method evaluator tests ────────────────────────────────────────────────
//
// These tests append synthetic Method nodes into the global namespace *without*
// calling __reset_for_test(), so they do not disturb the boot-time namespace
// that smoke_aml_namespace_built_at_boot relies on.  Each uses a distinct
// 4-char NameSeg so find_node() always matches the freshly-added node.

/// Build a `Method(\NAME, flags, body)` AML blob where `name4` is the exact
/// 4-byte NameSeg (e.g. `b"EV1_"`; trailing underscores are stripped by the
/// namespace builder, yielding path `\EV1`).
fn build_eval_method_blob(name4: &[u8; 4], flags: u8, body: &[u8]) -> alloc::vec::Vec<u8> {
    // NameString = root char (\) + 4-byte NameSeg.
    // PkgLength value = 1 (PkgLength byte) + 1 (root char) + 4 (NameSeg)
    //                 + 1 (flags) + body.len().
    let pkg_total = 1 + 1 + 4 + 1 + body.len();
    let mut blob = alloc::vec::Vec::new();
    blob.push(0x14); // MethodOp
    blob.push(pkg_total as u8); // single-byte PkgLength (must fit in 6 bits)
    blob.push(b'\\'); // root char
    blob.extend_from_slice(name4); // 4-byte NameSeg
    blob.push(flags); // MethodFlags
    blob.extend_from_slice(body);
    blob
}

fn smoke_aml_eval_add() -> TestResult {
    // Method(\EV1_, 0) { Return(Add(2, 3, Local0)) } → 5
    let body: &[u8] = &[
        0xA4, // ReturnOp
        0x72, // AddOp
        0x0A, 0x02, // BytePrefix 2
        0x0A, 0x03, // BytePrefix 3
        0x60, // Local0 (target)
    ];
    let blob = build_eval_method_blob(b"EV1_", 0, body);
    if crate::__parse_body_for_test(&blob, "\\").is_err() {
        return TestResult::Fail("parse failed");
    }
    match crate::eval::evaluate_method("\\EV1", &[]) {
        Ok(crate::Value::Integer(5)) => TestResult::Pass,
        Ok(_) => TestResult::Fail("expected Integer(5)"),
        Err(_) => TestResult::Fail("evaluate_method failed"),
    }
}
kernel_test_in!("aml", smoke_aml_eval_add);

fn smoke_aml_eval_store_buffer_name_round_trip() -> TestResult {
    // ACPI 6.5 §19.6.116: Store copies the source object into the
    // destination name, and a later read yields the stored object.
    // Regression pin: the evaluator used to convert a stored Buffer
    // into NameValue::Unparsed { offset: 0, .. } — a pointer into
    // the static AML store that a runtime value has no bytes in —
    // silently destroying the data. Firmware-shaped consumers hit
    // this first: a WMI method's `Store(Arg2, LAST)` recorder (the
    // Dell/HP fixture conversations in drivers/platform) read back
    // nothing even though the caller sent the exact buffer.
    //
    // Name(\SBF, Buffer(4) {0,0,0,0})
    let mut name_blob: alloc::vec::Vec<u8> = alloc::vec::Vec::new();
    name_blob.push(0x08); // NameOp
    name_blob.extend_from_slice(b"SBF_");
    name_blob.push(0x11); // BufferOp
    name_blob.push(1 + 2 + 4); // PkgLength (itself + size term + data)
    name_blob.push(0x0A); // BytePrefix
    name_blob.push(4); // buffer size
    name_blob.extend_from_slice(&[0, 0, 0, 0]);
    if crate::__parse_body_for_test(&name_blob, "\\").is_err() {
        return TestResult::Fail("buffer name parse failed");
    }
    // Name(\SPK, Package(0) {})
    let mut pkg_name_blob: alloc::vec::Vec<u8> = alloc::vec::Vec::new();
    pkg_name_blob.push(0x08); // NameOp
    pkg_name_blob.extend_from_slice(b"SPK_");
    pkg_name_blob.push(0x12); // PackageOp
    pkg_name_blob.push(2); // PkgLength (itself + NumElements)
    pkg_name_blob.push(0); // NumElements
    if crate::__parse_body_for_test(&pkg_name_blob, "\\").is_err() {
        return TestResult::Fail("package name parse failed");
    }

    // Method(\STB, 1) { Store(Arg0, \SBF); Return(\SBF) }
    let mut stb_body: alloc::vec::Vec<u8> = alloc::vec::Vec::new();
    stb_body.push(0x70); // StoreOp
    stb_body.push(0x68); // Arg0
    stb_body.push(b'\\');
    stb_body.extend_from_slice(b"SBF_");
    stb_body.push(0xA4); // ReturnOp
    stb_body.push(b'\\');
    stb_body.extend_from_slice(b"SBF_");
    let blob = build_eval_method_blob(b"STB_", 1, &stb_body);
    if crate::__parse_body_for_test(&blob, "\\").is_err() {
        return TestResult::Fail("store method parse failed");
    }
    // Method(\STP, 1) { Store(Arg0, \SPK); Return(\SPK) }
    let mut stp_body: alloc::vec::Vec<u8> = alloc::vec::Vec::new();
    stp_body.push(0x70); // StoreOp
    stp_body.push(0x68); // Arg0
    stp_body.push(b'\\');
    stp_body.extend_from_slice(b"SPK_");
    stp_body.push(0xA4); // ReturnOp
    stp_body.push(b'\\');
    stp_body.extend_from_slice(b"SPK_");
    let blob = build_eval_method_blob(b"STP_", 1, &stp_body);
    if crate::__parse_body_for_test(&blob, "\\").is_err() {
        return TestResult::Fail("package store method parse failed");
    }

    // Buffer round-trip through the evaluator's own read path.
    let payload = alloc::vec![0xDE, 0xAD, 0xBE, 0xEF];
    match crate::eval::evaluate_method(
        "\\STB",
        &[crate::Value::Buffer(crate::shared::shared_bytes(&payload))],
    ) {
        Ok(crate::Value::Buffer(b)) if b == payload => {}
        Ok(_) => return TestResult::Fail("stored buffer did not read back as itself"),
        Err(_) => return TestResult::Fail("store method evaluation failed"),
    }
    // And through the namespace, the channel value-level consumers
    // (e.g. the platform WMI fixtures) observe.
    match crate::find_node("\\SBF") {
        Some(n) => match n.value {
            Some(crate::NameValue::Buffer(b)) if b == payload => {}
            _ => return TestResult::Fail("stored buffer not a live Buffer in the namespace"),
        },
        None => return TestResult::Fail("\\SBF missing after store"),
    }

    // Package round-trip (Integer + nested Buffer elements).
    let pkg = crate::Value::Package(crate::shared::shared_vec_of([
        crate::Value::Integer(9),
        crate::Value::Buffer(crate::shared::shared_bytes(&[1, 2])),
    ]));
    match crate::eval::evaluate_method("\\STP", &[pkg]) {
        Ok(crate::Value::Package(p)) => {
            if p.len() != 2
                || p[0] != crate::Value::Integer(9)
                || p[1] != crate::Value::Buffer(crate::shared::shared_bytes(&[1, 2]))
            {
                return TestResult::Fail("stored package elements changed in transit");
            }
        }
        Ok(_) => return TestResult::Fail("stored package did not read back as a package"),
        Err(_) => return TestResult::Fail("package store evaluation failed"),
    }
    TestResult::Pass
}
kernel_test_in!("aml", smoke_aml_eval_store_buffer_name_round_trip);

fn smoke_aml_eval_if_lequal() -> TestResult {
    // Method(\EV2_, 0) { Store(0x10, Local0); If(LEqual(Local0, 0x10)) { Return(One) } Return(Zero) } → 1
    let if_body: &[u8] = &[0xA4, 0x01]; // ReturnOp OneOp
    let pred: &[u8] = &[0x93, 0x60, 0x0A, 0x10]; // LEqual(Local0, 0x10)
                                                 // PkgLength for If: 1 (PkgLength byte) + pred.len() + if_body.len()
    let if_pkg_total = 1 + pred.len() + if_body.len();

    let mut body: alloc::vec::Vec<u8> = alloc::vec![
        0x70,
        0x0A,
        0x10,
        0x60, // Store(0x10, Local0)
        0xA0,
        if_pkg_total as u8, // IfOp PkgLength
    ];
    body.extend_from_slice(pred); // predicate
    body.extend_from_slice(if_body); // then-body
    body.extend_from_slice(&[0xA4, 0x00]); // Return(Zero)

    let blob = build_eval_method_blob(b"EV2_", 0, &body);
    if crate::__parse_body_for_test(&blob, "\\").is_err() {
        return TestResult::Fail("parse failed");
    }
    match crate::eval::evaluate_method("\\EV2", &[]) {
        Ok(crate::Value::Integer(1)) => TestResult::Pass,
        Ok(_) => TestResult::Fail("expected Integer(1)"),
        Err(_) => TestResult::Fail("evaluate_method failed"),
    }
}
kernel_test_in!("aml", smoke_aml_eval_if_lequal);

fn smoke_aml_eval_while_increment() -> TestResult {
    // Method(\EV3_, 0) { Store(0, Local0); While(LLess(Local0, 5)) { Increment(Local0) } Return(Local0) } → 5
    let while_body: &[u8] = &[0x75, 0x60]; // IncrementOp Local0
    let pred: &[u8] = &[0x95, 0x60, 0x0A, 0x05]; // LLess(Local0, 5)
                                                 // PkgLength for While: 1 (PkgLength byte) + pred.len() + while_body.len()
    let while_pkg_total = 1 + pred.len() + while_body.len();

    let mut body: alloc::vec::Vec<u8> = alloc::vec![
        0x70,
        0x00,
        0x60, // Store(0, Local0)
        0xA2,
        while_pkg_total as u8, // WhileOp PkgLength
    ];
    body.extend_from_slice(pred);
    body.extend_from_slice(while_body);
    body.extend_from_slice(&[0xA4, 0x60]); // Return(Local0)

    let blob = build_eval_method_blob(b"EV3_", 0, &body);
    if crate::__parse_body_for_test(&blob, "\\").is_err() {
        return TestResult::Fail("parse failed");
    }
    match crate::eval::evaluate_method("\\EV3", &[]) {
        Ok(crate::Value::Integer(5)) => TestResult::Pass,
        Ok(_) => TestResult::Fail("expected Integer(5)"),
        Err(_) => TestResult::Fail("evaluate_method failed"),
    }
}
kernel_test_in!("aml", smoke_aml_eval_while_increment);

fn smoke_aml_eval_multiply_arg() -> TestResult {
    // Method(\EV4_, 1) { Return(Multiply(Arg0, 7, Local0)) } called with [6] → 42
    let body: &[u8] = &[
        0xA4, // ReturnOp
        0x77, // MultiplyOp
        0x68, // Arg0
        0x0A, 0x07, // BytePrefix 7
        0x60, // Local0 (target)
    ];
    let blob = build_eval_method_blob(b"EV4_", 1, body);
    if crate::__parse_body_for_test(&blob, "\\").is_err() {
        return TestResult::Fail("parse failed");
    }
    let args = [crate::Value::Integer(6)];
    match crate::eval::evaluate_method("\\EV4", &args) {
        Ok(crate::Value::Integer(42)) => TestResult::Pass,
        Ok(_) => TestResult::Fail("expected Integer(42)"),
        Err(_) => TestResult::Fail("evaluate_method failed"),
    }
}
kernel_test_in!("aml", smoke_aml_eval_multiply_arg);

// ── AML recursion-budget tests (SEC-F1, #1289) ───────────────────────────────
//
/// Encode an ACPI PkgLength for `total` bytes, where `total`
/// includes the PkgLength bytes themselves. 1-byte form below 64,
/// 2-byte form below 4096 (ACPI 6.5 §20.2.5.2). Mirrors the
/// `read_pkg_length` decoder in eval.rs / lib.rs; the
/// single-byte-only `build_eval_method_blob` above cannot hold
/// the >63-byte bodies these tests build.
fn pkg_length_bytes(total: usize) -> alloc::vec::Vec<u8> {
    if total < 64 {
        alloc::vec![total as u8]
    } else {
        debug_assert!(total < 4096, "pkg length too large for 2-byte form");
        alloc::vec![0x40 | ((total & 0x0F) as u8), (total >> 4) as u8]
    }
}

/// PkgLength for a construct whose bytes after the PkgLength
/// itself number `payload`. The total depends on the PkgLength
/// byte count, which depends on the total — iterate to the fixed
/// point (at most two steps for our sizes: 1 ↔ 2 bytes).
fn pkg_length_for(payload: usize) -> alloc::vec::Vec<u8> {
    let mut len = 1usize;
    loop {
        let bytes = pkg_length_bytes(len + payload);
        if bytes.len() == len {
            return bytes;
        }
        len = bytes.len();
    }
}

/// Build a `Method(\NAME, flags, body)` blob with a correctly
/// sized (possibly multi-byte) PkgLength. Same shape as
/// `build_eval_method_blob`, without its 63-byte ceiling.
/// `Method(NAME, flags) { body }` with a relative NameSeg, so it lands
/// in whatever scope encloses it.
fn build_relative_method_blob(name4: &[u8; 4], flags: u8, body: &[u8]) -> alloc::vec::Vec<u8> {
    // PkgLength value = 1 (PkgLength byte) + 4 (NameSeg) + 1 (flags) + body.
    let pkg_total = 1 + 4 + 1 + body.len();
    let mut blob = alloc::vec::Vec::new();
    blob.push(0x14); // MethodOp
    blob.push(pkg_total as u8); // single-byte PkgLength (must fit in 6 bits)
    blob.extend_from_slice(name4);
    blob.push(flags);
    blob.extend_from_slice(body);
    blob
}

fn build_eval_method_blob_long(name4: &[u8; 4], flags: u8, body: &[u8]) -> alloc::vec::Vec<u8> {
    // PkgLength covers itself + root char + NameSeg + flags + body.
    let pkglen = pkg_length_for(1 + 4 + 1 + body.len());
    let mut blob = alloc::vec::Vec::new();
    blob.push(0x14); // MethodOp
    blob.extend_from_slice(&pkglen);
    blob.push(b'\\');
    blob.extend_from_slice(name4);
    blob.push(flags);
    blob.extend_from_slice(body);
    blob
}

fn smoke_aml_eval_self_recursive_method_stops_at_depth_budget() -> TestResult {
    // Method(\RCR1, 0) { Return(\RCR1) } — direct self-recursion.
    // Before SEC-F1 this recursed until the stack gave out: the
    // `While` iteration cap never applied because there is no
    // loop, and each frame copied the method body. Now the
    // call-depth budget must stop it with
    // `RecursionDepthExceeded`, fail-closed (not Integer(0)).
    let body: &[u8] = &[0xA4, 0x5C, b'R', b'C', b'R', b'1'];
    let blob = build_eval_method_blob(b"RCR1", 0, body);
    if crate::__parse_body_for_test(&blob, "\\").is_err() {
        return TestResult::Fail("parse failed");
    }
    match crate::eval::evaluate_method("\\RCR1", &[]) {
        Err(crate::AmlError::RecursionDepthExceeded) => TestResult::Pass,
        Ok(_) => TestResult::Fail("self-recursive method returned Ok (bound not enforced)"),
        Err(_) => TestResult::Fail("self-recursive method failed with the wrong error"),
    }
}
kernel_test_in!(
    "aml",
    smoke_aml_eval_self_recursive_method_stops_at_depth_budget
);

fn smoke_aml_eval_nested_method_chain_under_budget_completes() -> TestResult {
    // Four-deep helper chain, the shape real DSDTs use
    // (`_PRT`/`_DSM` detours): \CHN1 → \CHN2 → \CHN3 → \CHN4 → 7.
    // Must complete well under the 16-level call budget.
    let leaf: &[u8] = &[0xA4, 0x0A, 0x07]; // Return(7)
    for (name, next) in [
        (b"CHN4", None),
        (b"CHN3", Some(b"CHN4")),
        (b"CHN2", Some(b"CHN3")),
        (b"CHN1", Some(b"CHN2")),
    ] {
        let body: alloc::vec::Vec<u8> = match next {
            None => leaf.to_vec(),
            Some(n) => alloc::vec![0xA4, 0x5C, n[0], n[1], n[2], n[3]],
        };
        let blob = build_eval_method_blob(name, 0, &body);
        if crate::__parse_body_for_test(&blob, "\\").is_err() {
            return TestResult::Fail("parse failed");
        }
    }
    match crate::eval::evaluate_method("\\CHN1", &[]) {
        Ok(crate::Value::Integer(7)) => TestResult::Pass,
        Ok(_) => TestResult::Fail("expected Integer(7)"),
        Err(_) => TestResult::Fail("evaluate_method failed"),
    }
}
kernel_test_in!(
    "aml",
    smoke_aml_eval_nested_method_chain_under_budget_completes
);

/// Build `Add(Add(...Add(1, 2)...), 0, Local0)` nested `levels`
/// deep, wrapped in `Return(...)`. Each level adds one AddOp
/// (0x72) + one `BytePrefix 0` operand + one Local0 target.
fn nested_add_body(levels: usize) -> alloc::vec::Vec<u8> {
    let mut inner: alloc::vec::Vec<u8> = alloc::vec![0x72, 0x0A, 0x01, 0x0A, 0x02, 0x60];
    for _ in 1..levels {
        let mut outer = alloc::vec![0x72];
        outer.extend_from_slice(&inner);
        outer.extend_from_slice(&[0x0A, 0x00, 0x60]);
        inner = outer;
    }
    let mut body = alloc::vec![0xA4];
    body.extend_from_slice(&inner);
    body
}

fn smoke_aml_eval_deeply_nested_term_arg_stops() -> TestResult {
    // 40 nested Adds: expression nesting far past the 32-level
    // budget. Must fail closed with RecursionDepthExceeded, not
    // recurse until the stack gives out.
    let blob = build_eval_method_blob_long(b"ADDX", 0, &nested_add_body(40));
    if crate::__parse_body_for_test(&blob, "\\").is_err() {
        return TestResult::Fail("parse failed");
    }
    match crate::eval::evaluate_method("\\ADDX", &[]) {
        Err(crate::AmlError::RecursionDepthExceeded) => {}
        Ok(_) => return TestResult::Fail("40-deep Add nest returned Ok (bound not enforced)"),
        Err(_) => return TestResult::Fail("40-deep Add nest failed with the wrong error"),
    }
    // Control: 8 nested Adds complete with the right value
    // (innermost 1 + 2 = 3, every outer level adds 0).
    let blob = build_eval_method_blob_long(b"ADDY", 0, &nested_add_body(8));
    if crate::__parse_body_for_test(&blob, "\\").is_err() {
        return TestResult::Fail("control parse failed");
    }
    match crate::eval::evaluate_method("\\ADDY", &[]) {
        Ok(crate::Value::Integer(3)) => TestResult::Pass,
        Ok(_) => TestResult::Fail("expected Integer(3) for 8-deep control"),
        Err(_) => TestResult::Fail("8-deep control failed"),
    }
}
kernel_test_in!("aml", smoke_aml_eval_deeply_nested_term_arg_stops);

/// Build `If(One) { ... If(One) { Return(9) } ... }` nested
/// `levels` deep. Each level adds IfOp + PkgLength + OneOp
/// predicate around the inner body.
fn nested_if_body(levels: usize) -> alloc::vec::Vec<u8> {
    let mut inner: alloc::vec::Vec<u8> = alloc::vec![0xA4, 0x0A, 0x09];
    for _ in 0..levels {
        // PkgLength covers itself + predicate (1) + inner body.
        let pkglen = pkg_length_for(1 + inner.len());
        let mut outer = alloc::vec![0xA0];
        outer.extend_from_slice(&pkglen);
        outer.push(0x01); // OneOp predicate
        outer.extend_from_slice(&inner);
        inner = outer;
    }
    inner
}

fn smoke_aml_eval_nested_if_stops_at_nesting_budget() -> TestResult {
    // 40 nested Ifs: TermList nesting far past the 32-level
    // budget. `If` bodies recurse through `walk_term_list`, not
    // `eval_term_arg`, so this exercises the second half of the
    // shared nesting gauge. Must fail closed.
    let blob = build_eval_method_blob_long(b"IFDX", 0, &nested_if_body(40));
    if crate::__parse_body_for_test(&blob, "\\").is_err() {
        return TestResult::Fail("parse failed");
    }
    match crate::eval::evaluate_method("\\IFDX", &[]) {
        Err(crate::AmlError::RecursionDepthExceeded) => {}
        Ok(_) => return TestResult::Fail("40-deep If nest returned Ok (bound not enforced)"),
        Err(_) => return TestResult::Fail("40-deep If nest failed with the wrong error"),
    }
    // Control: 8 nested Ifs complete and return 9.
    let blob = build_eval_method_blob_long(b"IFDY", 0, &nested_if_body(8));
    if crate::__parse_body_for_test(&blob, "\\").is_err() {
        return TestResult::Fail("control parse failed");
    }
    match crate::eval::evaluate_method("\\IFDY", &[]) {
        Ok(crate::Value::Integer(9)) => TestResult::Pass,
        Ok(_) => TestResult::Fail("expected Integer(9) for 8-deep control"),
        Err(_) => TestResult::Fail("8-deep control failed"),
    }
}
kernel_test_in!("aml", smoke_aml_eval_nested_if_stops_at_nesting_budget);

fn smoke_aml_eval_while_calling_recursive_method_stops() -> TestResult {
    // The audit's headline bypass: a `While` body can invoke
    // methods, and method self-recursion bypasses the `While`
    // iteration cap entirely (there is no loop in the recursive
    // method itself). \WRC2 is self-recursive; \WRC1 calls it
    // from a `While(One)` body. The evaluation must abort on the
    // first iteration with RecursionDepthExceeded — not spin
    // 1,000,000 iterations, and not recurse unboundedly.
    let rec_body: &[u8] = &[0xA4, 0x5C, b'W', b'R', b'C', b'2'];
    let blob = build_eval_method_blob(b"WRC2", 0, rec_body);
    if crate::__parse_body_for_test(&blob, "\\").is_err() {
        return TestResult::Fail("parse failed");
    }
    // While(One) { \WRC2() } Return(One).
    // WhileOp PkgLength: 1 (PkgLength) + 1 (OneOp pred) + 5
    // (NameString \WRC2 as a statement) = 7.
    let body: &[u8] = &[
        0xA2, 0x07, // WhileOp, PkgLength 7
        0x01, // OneOp predicate (always true)
        0x5C, b'W', b'R', b'C', b'2', // statement call \WRC2()
        0xA4, 0x01, // Return(One)
    ];
    let blob = build_eval_method_blob(b"WRC1", 0, body);
    if crate::__parse_body_for_test(&blob, "\\").is_err() {
        return TestResult::Fail("parse failed");
    }
    match crate::eval::evaluate_method("\\WRC1", &[]) {
        Err(crate::AmlError::RecursionDepthExceeded) => TestResult::Pass,
        Ok(_) => TestResult::Fail("While calling recursive method returned Ok"),
        Err(_) => TestResult::Fail("While calling recursive method failed with the wrong error"),
    }
}
kernel_test_in!("aml", smoke_aml_eval_while_calling_recursive_method_stops);

/// Build `Scope(NAME) { <inner> }` with a correctly sized
/// (possibly multi-byte) PkgLength. `name4` is a bare 4-byte
/// NameSeg, resolved relative to the enclosing scope.
fn scope_blob(name4: &[u8; 4], inner: &[u8]) -> alloc::vec::Vec<u8> {
    let pkglen = pkg_length_for(4 + inner.len());
    let mut blob = alloc::vec::Vec::new();
    blob.push(0x10); // ScopeOp
    blob.extend_from_slice(&pkglen);
    blob.extend_from_slice(name4);
    blob.extend_from_slice(inner);
    blob
}

fn smoke_aml_namespace_deep_scope_nesting_stops() -> TestResult {
    // 20 nested scopes (Z00..Z19), a Method at depth 3
    // (\Z00.Z01.Z02.ZPK1) and one at depth 20
    // (\Z00.…Z19.ZPK2). Namespace build must stop descending at
    // the 16-level budget: the parse itself survives (soft-fail —
    // one pathological nest must not cost the whole table), the
    // shallow method registers, and the deep method is absent
    // (later lookups fail with the already-handled
    // MethodNotFound). Expected node count: scopes Z00..Z15 (16;
    // Z15 is registered by its parent before its body walk hits
    // the budget) + ZPK1 = 17.
    // Relative names: a root-prefixed `\ZPK1` would register at the
    // root whatever scope encloses it.
    let deep_method = build_relative_method_blob(b"ZPK2", 0, &[0xA4, 0x0A, 0x02]);
    let shallow_method = build_relative_method_blob(b"ZPK1", 0, &[0xA4, 0x0A, 0x01]);
    // Innermost: Scope(Z19) { Method ZPK2 }.
    let mut inner = scope_blob(b"Z19_", &deep_method);
    // Wrap Z18..Z03 around it.
    for i in (3..19).rev() {
        let name = [b'Z', b'0' + (i / 10) as u8, b'0' + (i % 10) as u8, b'_'];
        inner = scope_blob(&name, &inner);
    }
    // Scope(Z02) { Method ZPK1, Scope(Z03) { ... } }.
    let mut z02_body = shallow_method;
    z02_body.extend_from_slice(&inner);
    inner = scope_blob(b"Z02_", &z02_body);
    // Wrap Z01, Z00 around it.
    for i in (0..2).rev() {
        let name = [b'Z', b'0' + (i / 10) as u8, b'0' + (i % 10) as u8, b'_'];
        inner = scope_blob(&name, &inner);
    }
    let n = match crate::__parse_body_for_test(&inner, "\\") {
        Ok(n) => n,
        Err(_) => return TestResult::Fail("parse failed"),
    };
    if n != 17 {
        return TestResult::Fail("expected 17 nodes (16 scopes + shallow method)");
    }
    if crate::find_node("\\Z00.Z01.Z02.ZPK1").is_none() {
        return TestResult::Fail("shallow method ZPK1 missing");
    }
    if crate::find_node("\\Z00.Z01.Z02.Z03.Z04.Z05.Z06.Z07.Z08.Z09.Z10.Z11.Z12.Z13.Z14.Z15")
        .is_none()
    {
        return TestResult::Fail("scope Z15 missing");
    }
    if crate::find_node("\\Z00.Z01.Z02.Z03.Z04.Z05.Z06.Z07.Z08.Z09.Z10.Z11.Z12.Z13.Z14.Z15.Z16")
        .is_some()
    {
        return TestResult::Fail("scope Z16 registered past the budget");
    }
    if crate::find_node(
        "\\Z00.Z01.Z02.Z03.Z04.Z05.Z06.Z07.Z08.Z09.Z10.Z11.Z12.Z13.Z14.Z15.Z16.Z17.Z18.Z19.ZPK2",
    )
    .is_some()
    {
        return TestResult::Fail("deep method ZPK2 registered past the budget");
    }
    TestResult::Pass
}
kernel_test_in!("aml", smoke_aml_namespace_deep_scope_nesting_stops);

// ── Resource template tests ──────────────────────────────────────────────────

fn smoke_aml_resource_irq_io_endtag() -> TestResult {
    // IRQ descriptor (mask 0x0010 = IRQ4) + IO Port + EndTag
    let buf: &[u8] = &[
        0x22, 0x10, 0x00, // small IRQ: type=4, len=2; mask=0x0010
        0x47, 0x01, 0x00, 0x03, 0x00, 0x03, 0x01, 0x08, // IO port: type=8, len=7
        0x79, 0x00, // EndTag
    ];
    let items = match crate::resource::decode_resource_template(buf) {
        Ok(v) => v,
        Err(e) => {
            let _ = match e {
                crate::resource::ResourceError::Truncated => "truncated",
                crate::resource::ResourceError::BadTag => "bad tag",
                crate::resource::ResourceError::NoEndTag => "no end tag",
            };
            return TestResult::Fail("decode_resource_template failed");
        }
    };
    if items.len() != 3 {
        return TestResult::Fail("expected 3 items");
    }
    match &items[0] {
        crate::resource::ResourceItem::Irq { mask, flags } => {
            if *mask != 0x0010 {
                return TestResult::Fail("IRQ mask wrong");
            }
            if flags.is_some() {
                return TestResult::Fail("IRQ flags should be None");
            }
        }
        _ => return TestResult::Fail("item[0] not Irq"),
    }
    match &items[1] {
        crate::resource::ResourceItem::Io {
            info,
            min,
            max,
            alignment,
            length,
        } => {
            if *info != 0x01 {
                return TestResult::Fail("IO info wrong");
            }
            if *min != 0x0300 {
                return TestResult::Fail("IO min wrong");
            }
            if *max != 0x0300 {
                return TestResult::Fail("IO max wrong");
            }
            if *alignment != 1 {
                return TestResult::Fail("IO alignment wrong");
            }
            if *length != 8 {
                return TestResult::Fail("IO length wrong");
            }
        }
        _ => return TestResult::Fail("item[1] not Io"),
    }
    match &items[2] {
        crate::resource::ResourceItem::EndTag => {}
        _ => return TestResult::Fail("item[2] not EndTag"),
    }
    TestResult::Pass
}
kernel_test_in!("aml", smoke_aml_resource_irq_io_endtag);

fn smoke_aml_resource_memory32fixed_large_tag() -> TestResult {
    // Large tag 0x86 (Memory32Fixed), length=9, then EndTag
    let buf: &[u8] = &[
        0x86, 0x09, 0x00, // large tag 0x86, payload length = 9
        0x00, // info = 0
        0x00, 0x00, 0x00, 0xFE, // base = 0xFE000000
        0x00, 0x00, 0x10, 0x00, // length = 0x00100000
        0x79, 0x00, // EndTag
    ];
    let items = match crate::resource::decode_resource_template(buf) {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("decode_resource_template failed"),
    };
    if items.len() != 2 {
        return TestResult::Fail("expected 2 items");
    }
    match &items[0] {
        crate::resource::ResourceItem::Memory32Fixed { info, base, length } => {
            if *info != 0 {
                return TestResult::Fail("Memory32Fixed info wrong");
            }
            if *base != 0xFE00_0000 {
                return TestResult::Fail("Memory32Fixed base wrong");
            }
            if *length != 0x0010_0000 {
                return TestResult::Fail("Memory32Fixed length wrong");
            }
        }
        _ => return TestResult::Fail("item[0] not Memory32Fixed"),
    }
    match &items[1] {
        crate::resource::ResourceItem::EndTag => {}
        _ => return TestResult::Fail("item[1] not EndTag"),
    }
    TestResult::Pass
}
kernel_test_in!("aml", smoke_aml_resource_memory32fixed_large_tag);

/// Large-descriptor tags follow ACPICA's `ACPI_RESOURCE_NAME_*`
/// (aclocal.h): 0x81 Memory24, 0x88 Word, 0x8A QWord, 0x8B Extended
/// address space; small 0x55 is FixedDMA. A PCI host bridge `_CRS`
/// (WordBusNumber + QWordMemory, as QEMU q35 and most laptop DSDTs
/// emit) must decode every window instead of dropping it as
/// `Unknown`.
fn smoke_aml_resource_word_qword_extended_memory24_fixed_dma() -> TestResult {
    use crate::resource::ResourceItem as R;
    let mut buf: alloc::vec::Vec<u8> = alloc::vec::Vec::new();
    // WordBusNumber(ResourceProducer, MinFixed, MaxFixed, PosDecode,
    //               0, 0x00, 0xFF, 0, 0x100)
    buf.extend_from_slice(&[0x88, 0x0D, 0x00, 0x02, 0x0C, 0x00]);
    for v in [0u16, 0x0000, 0x00FF, 0x0000, 0x0100] {
        buf.extend_from_slice(&v.to_le_bytes());
    }
    // QWordMemory: 512 GiB window above 4 GiB.
    buf.extend_from_slice(&[0x8A, 0x2B, 0x00, 0x00, 0x0C, 0x03]);
    for v in [0u64, 0x80_0000_0000, 0xFF_FFFF_FFFF, 0, 0x80_0000_0000] {
        buf.extend_from_slice(&v.to_le_bytes());
    }
    // ExtendedMemory, revision 1, attributes = EFI_MEMORY_UC.
    buf.extend_from_slice(&[0x8B, 0x35, 0x00, 0x00, 0x0C, 0x00, 0x01, 0x00]);
    for v in [0u64, 0xFED0_0000, 0xFED0_0FFF, 0, 0x1000, 0x1] {
        buf.extend_from_slice(&v.to_le_bytes());
    }
    // Memory24(ReadWrite, 0x0C00, 0x0C00, 1, 0x100): fields hold bits 23:8.
    buf.extend_from_slice(&[0x81, 0x09, 0x00, 0x01]);
    for v in [0x000Cu16, 0x000C, 0x0001, 0x0001] {
        buf.extend_from_slice(&v.to_le_bytes());
    }
    // FixedDMA(0x18, 2, Width32bit)
    buf.extend_from_slice(&[0x55, 0x18, 0x00, 0x02, 0x00, 0x02]);
    buf.extend_from_slice(&[0x79, 0x00]);

    let items = match crate::resource::decode_resource_template(&buf) {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("decode_resource_template failed"),
    };
    if items.len() != 6 {
        return TestResult::Fail("expected 5 descriptors + EndTag");
    }
    if items[0]
        != (R::AddressSpace16 {
            kind: 2,
            flags: 0x0C,
            type_flags: 0,
            granularity: 0,
            min: 0,
            max: 0xFF,
            translation: 0,
            length: 0x100,
        })
    {
        return TestResult::Fail("Word bus-number window misdecoded");
    }
    if items[1]
        != (R::AddressSpace64 {
            kind: 0,
            flags: 0x0C,
            type_flags: 0x03,
            granularity: 0,
            min: 0x80_0000_0000,
            max: 0xFF_FFFF_FFFF,
            translation: 0,
            length: 0x80_0000_0000,
        })
    {
        return TestResult::Fail("QWord memory window misdecoded");
    }
    if items[2]
        != (R::ExtendedAddressSpace {
            kind: 0,
            flags: 0x0C,
            type_flags: 0,
            revision: 1,
            granularity: 0,
            min: 0xFED0_0000,
            max: 0xFED0_0FFF,
            translation: 0,
            length: 0x1000,
            attributes: 1,
        })
    {
        return TestResult::Fail("Extended address space misdecoded");
    }
    if items[3]
        != (R::Memory24 {
            info: 1,
            min: 0xC00,
            max: 0xC00,
            alignment: 1,
            length: 0x100,
        })
    {
        return TestResult::Fail("Memory24 not scaled to bytes");
    }
    if items[4]
        != (R::FixedDma {
            request_line: 0x18,
            channel: 2,
            width: 2,
        })
    {
        return TestResult::Fail("FixedDMA misdecoded");
    }
    if items[5] != R::EndTag {
        return TestResult::Fail("missing EndTag");
    }
    TestResult::Pass
}
kernel_test_in!(
    "aml",
    smoke_aml_resource_word_qword_extended_memory24_fixed_dma
);

/// A short (truncated-payload) Word or QWord descriptor stays
/// `Unknown` rather than being read past its length.
fn smoke_aml_resource_short_address_descriptors_stay_unknown() -> TestResult {
    let buf: &[u8] = &[
        0x88, 0x02, 0x00, 0x02, 0x0C, // Word with a 2-byte payload
        0x8A, 0x0D, 0x00, 0x00, 0x0C, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, // QWord with a Word-sized payload
        0x79, 0x00,
    ];
    let items = match crate::resource::decode_resource_template(buf) {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("decode_resource_template failed"),
    };
    let unknown = |i: usize, want: u8| matches!(&items[i], crate::resource::ResourceItem::Unknown { tag, .. } if *tag == want);
    if items.len() != 3 || !unknown(0, 0x88) || !unknown(1, 0x8A) {
        return TestResult::Fail("short address descriptors were decoded");
    }
    TestResult::Pass
}
kernel_test_in!(
    "aml",
    smoke_aml_resource_short_address_descriptors_stay_unknown
);

fn smoke_aml_resource_i2c_serial_bus_decode() -> TestResult {
    // Real-shape I2cSerialBus descriptor for a touchpad at 7-bit
    // address 0x2C on bus "\\_SB.I2CA" running 400 kHz.
    //
    // Large tag 0x8E (0x0E + bit-7 set) followed by 2-byte length.
    // Common header (9 bytes): rev=1, src_idx=0, bus_type=1 (I2C),
    // gen_flags=0, type_flags=0 (7-bit addr), type_rev=1,
    // type_data_len=6.
    // Type-specific (6 bytes): connection_speed=400_000 LE,
    // slave_address=0x2C LE.
    // ResourceSource: "\\_SB.I2CA\0" (10 bytes).
    let res_src = b"\\_SB.I2CA\0";
    let payload_len = 9u16 + 6 + res_src.len() as u16; // = 25
    let mut buf = alloc::vec::Vec::new();
    buf.push(0x8E); // large tag 0x0E
    buf.extend_from_slice(&payload_len.to_le_bytes());
    // Common Serial Bus header
    buf.extend_from_slice(&[
        0x01, 0x00, 0x01, 0x00, // rev, src_idx, bus_type=I2C, gen_flags
        0x00, 0x00, 0x01, // type_flags=0 (7-bit), type_rev=1
        0x06, 0x00, // type_data_len=6
    ]);
    // I2C type-specific data
    buf.extend_from_slice(&400_000u32.to_le_bytes());
    buf.extend_from_slice(&0x002Cu16.to_le_bytes());
    // ResourceSource string
    buf.extend_from_slice(res_src);
    // EndTag
    buf.extend_from_slice(&[0x79, 0x00]);

    let items = match crate::resource::decode_resource_template(&buf) {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("decode failed"),
    };
    if items.len() != 2 {
        return TestResult::Fail("expected 2 items");
    }
    match &items[0] {
        crate::resource::ResourceItem::I2cSerialBus {
            slave_address,
            addr_10bit,
            connection_speed,
            slave_mode,
            resource_source,
            resource_source_index,
        } => {
            if *slave_address != 0x2C {
                return TestResult::Fail("slave_address wrong");
            }
            if *addr_10bit {
                return TestResult::Fail("addr_10bit should be false");
            }
            if *connection_speed != 400_000 {
                return TestResult::Fail("connection_speed wrong");
            }
            if *slave_mode {
                return TestResult::Fail("slave_mode should be false");
            }
            if resource_source != "\\_SB.I2CA" {
                return TestResult::Fail("resource_source wrong");
            }
            if *resource_source_index != 0 {
                return TestResult::Fail("resource_source_index wrong");
            }
        }
        _ => return TestResult::Fail("item[0] not I2cSerialBus"),
    }
    TestResult::Pass
}
kernel_test_in!("aml", smoke_aml_resource_i2c_serial_bus_decode);

fn smoke_aml_resource_i2c_serial_bus_10bit() -> TestResult {
    // Same shape as above but 10-bit addressing flag set.
    let res_src = b"\\_SB.I2CB\0";
    let payload_len = 9u16 + 6 + res_src.len() as u16;
    let mut buf = alloc::vec::Vec::new();
    buf.push(0x8E);
    buf.extend_from_slice(&payload_len.to_le_bytes());
    buf.extend_from_slice(&[
        0x01, 0x00, 0x01, 0x00, 0x01, 0x00, 0x01, 0x06, 0x00, // type_flags=0x0001 (10-bit)
    ]);
    buf.extend_from_slice(&100_000u32.to_le_bytes());
    buf.extend_from_slice(&0x0150u16.to_le_bytes());
    buf.extend_from_slice(res_src);
    buf.extend_from_slice(&[0x79, 0x00]);

    let items = crate::resource::decode_resource_template(&buf)
        .unwrap_or_else(|_| crate::shared::shared_vec());
    match items.first() {
        Some(crate::resource::ResourceItem::I2cSerialBus {
            addr_10bit: true,
            slave_address: 0x0150,
            connection_speed: 100_000,
            ..
        }) => TestResult::Pass,
        _ => TestResult::Fail("10-bit I2cSerialBus didn't decode"),
    }
}
kernel_test_in!("aml", smoke_aml_resource_i2c_serial_bus_10bit);

fn smoke_aml_resource_gpio_int_decode() -> TestResult {
    // GpioInt for a touchpad attention line: edge-triggered, active
    // low, single pin 130, parented to "\\_SB.GPIO".
    //
    // ACPI GPIO flags: bit0=1 is edge, bits1..2=1 is active-low.
    // Descriptor offsets include the three-byte large-resource header.
    // The fixed payload header is twenty bytes.
    //
    // Pins: 1 pin = 2 bytes, then resource source string + NUL.
    let res_src = b"\\_SB.GPIO\0";
    let pin_count = 1usize;
    let pin_bytes = pin_count * 2;
    // Payload = 20 (header) + pin_bytes + res_src.len()
    let payload_len = 20u16 + pin_bytes as u16 + res_src.len() as u16;
    let header_total = 3u16; // 1 tag byte + 2 length bytes
    let pin_off = header_total + 20; // = 23
    let res_off = pin_off + pin_bytes as u16; // = 25

    let mut buf = alloc::vec::Vec::new();
    buf.push(0x8C); // large tag 0x0C
    buf.extend_from_slice(&payload_len.to_le_bytes());
    // Header bytes 0..19
    buf.push(0x01); // rev
    buf.push(0x00); // conn_type=0 (Interrupt)
    buf.extend_from_slice(&0x0001u16.to_le_bytes()); // general flags (consumer)
    buf.extend_from_slice(&0x0003u16.to_le_bytes()); // intr_io_flags: edge, active-low
    buf.push(0x01); // pin_config = pull-up
    buf.extend_from_slice(&0u16.to_le_bytes()); // drive strength
    buf.extend_from_slice(&50u16.to_le_bytes()); // debounce_timeout 500us
    buf.extend_from_slice(&pin_off.to_le_bytes());
    buf.push(0x00); // res_src_idx
    buf.extend_from_slice(&res_off.to_le_bytes());
    buf.extend_from_slice(&0u16.to_le_bytes()); // vendor data offset
    buf.extend_from_slice(&0u16.to_le_bytes()); // vendor data length
                                                // Pin Table: pin 130
    buf.extend_from_slice(&130u16.to_le_bytes());
    // ResourceSource
    buf.extend_from_slice(res_src);
    // EndTag
    buf.extend_from_slice(&[0x79, 0x00]);

    let items = crate::resource::decode_resource_template(&buf)
        .unwrap_or_else(|_| crate::shared::shared_vec());
    match items.first() {
        Some(crate::resource::ResourceItem::GpioInt {
            level_triggered: false,
            polarity: 1,
            shared: false,
            wake: false,
            pin_config: 1,
            debounce_timeout: 50,
            pins,
            resource_source,
            resource_source_index: 0,
        }) => {
            if pins != &alloc::vec![130u16] {
                return TestResult::Fail("pins wrong");
            }
            if resource_source != "\\_SB.GPIO" {
                return TestResult::Fail("resource_source wrong");
            }
            TestResult::Pass
        }
        Some(other) => {
            let _ = other;
            TestResult::Fail("GpioInt fields didn't match expected")
        }
        None => TestResult::Fail("no items decoded"),
    }
}
kernel_test_in!("aml", smoke_aml_resource_gpio_int_decode);

fn smoke_aml_resource_gpio_io_decode() -> TestResult {
    // GpioIo for a touchpad RESET# line: shared=false, pull-none,
    // drive=2000 (10-µA units → 20 mA), one pin at 12 on "\\_SB.GPIO".
    let res_src = b"\\_SB.GPIO\0";
    let pin_bytes = 2usize;
    let payload_len = 20u16 + pin_bytes as u16 + res_src.len() as u16;
    let pin_off = 23u16;
    let res_off = pin_off + pin_bytes as u16;

    let mut buf = alloc::vec::Vec::new();
    buf.push(0x8C);
    buf.extend_from_slice(&payload_len.to_le_bytes());
    buf.push(0x01); // rev
    buf.push(0x01); // conn_type=1 (IO)
    buf.extend_from_slice(&0x0001u16.to_le_bytes());
    buf.extend_from_slice(&0x0000u16.to_le_bytes()); // io_flags: not shared
    buf.push(0x03); // pin_config = pull-none
    buf.extend_from_slice(&2000u16.to_le_bytes()); // drive_strength
    buf.extend_from_slice(&100u16.to_le_bytes()); // debounce
    buf.extend_from_slice(&pin_off.to_le_bytes());
    buf.push(0x00);
    buf.extend_from_slice(&res_off.to_le_bytes());
    buf.extend_from_slice(&0u16.to_le_bytes());
    buf.extend_from_slice(&0u16.to_le_bytes());
    buf.extend_from_slice(&12u16.to_le_bytes());
    buf.extend_from_slice(res_src);
    buf.extend_from_slice(&[0x79, 0x00]);

    let items = crate::resource::decode_resource_template(&buf)
        .unwrap_or_else(|_| crate::shared::shared_vec());
    match items.first() {
        Some(crate::resource::ResourceItem::GpioIo {
            shared: false,
            pin_config: 3,
            drive_strength: 2000,
            debounce_timeout: 100,
            pins,
            resource_source,
            resource_source_index: 0,
        }) => {
            if pins != &alloc::vec![12u16] {
                return TestResult::Fail("pins wrong");
            }
            if resource_source != "\\_SB.GPIO" {
                return TestResult::Fail("resource_source wrong");
            }
            TestResult::Pass
        }
        _ => TestResult::Fail("GpioIo didn't decode as expected"),
    }
}
kernel_test_in!("aml", smoke_aml_resource_gpio_io_decode);

fn smoke_aml_resource_serial_bus_unknown_type_falls_through() -> TestResult {
    // Bus type 2 = SPI. Not decoded yet; should land in Unknown
    // rather than asserting/panicking.
    let payload_len = 9u16;
    let mut buf = alloc::vec::Vec::new();
    buf.push(0x8E);
    buf.extend_from_slice(&payload_len.to_le_bytes());
    buf.extend_from_slice(&[0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00]);
    buf.extend_from_slice(&[0x79, 0x00]);

    let items = crate::resource::decode_resource_template(&buf)
        .unwrap_or_else(|_| crate::shared::shared_vec());
    match items.first() {
        Some(crate::resource::ResourceItem::Unknown { tag: 0x8E, .. }) => TestResult::Pass,
        _ => TestResult::Fail("SPI bus type should fall through to Unknown"),
    }
}
kernel_test_in!(
    "aml",
    smoke_aml_resource_serial_bus_unknown_type_falls_through
);

fn smoke_aml_prt_decode() -> TestResult {
    use crate::Value;
    let entries_raw = crate::shared::shared_vec_of([
        Value::Package(crate::shared::shared_vec_of([
            Value::Integer(0x0001_FFFF),
            Value::Integer(0),  // INTA
            Value::Integer(0),  // no source name
            Value::Integer(16), // GSI 16
        ])),
        Value::Package(crate::shared::shared_vec_of([
            Value::Integer(0x0002_FFFF),
            Value::Integer(1), // INTB
            Value::String(crate::shared::SharedString::from("\\_SB.LNKB")),
            Value::Integer(0),
        ])),
    ]);
    let prt = match crate::resource::decode_prt(&entries_raw) {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("decode_prt failed"),
    };
    if prt.len() != 2 {
        return TestResult::Fail("expected 2 PrtEntry");
    }

    let e0 = &prt[0];
    if e0.address != 0x0001_FFFF {
        return TestResult::Fail("e0 address wrong");
    }
    if e0.pin != 0 {
        return TestResult::Fail("e0 pin wrong");
    }
    if e0.source.is_some() {
        return TestResult::Fail("e0 source should be None");
    }
    if e0.source_index != 16 {
        return TestResult::Fail("e0 source_index wrong");
    }

    let e1 = &prt[1];
    if e1.address != 0x0002_FFFF {
        return TestResult::Fail("e1 address wrong");
    }
    if e1.pin != 1 {
        return TestResult::Fail("e1 pin wrong");
    }
    match &e1.source {
        Some(s) if s == "\\_SB.LNKB" => {}
        _ => return TestResult::Fail("e1 source wrong"),
    }
    if e1.source_index != 0 {
        return TestResult::Fail("e1 source_index wrong");
    }

    TestResult::Pass
}
kernel_test_in!("aml", smoke_aml_prt_decode);

// ── AML OpRegion / Field accessor smokes ─────────────────────────────────────

fn smoke_aml_oregion_sysmem_dword_field() -> TestResult {
    // Synthetic SystemMemory region pointing at an in-process buffer.
    //
    // AML declares:
    //   OpRegion(RGN0, SystemMemory, <buf_addr>, 8)
    //   Field(RGN0, DWordAcc, NoLock, Preserve) { F0, 32 }
    //
    // The buffer holds 0xCAFEBABE_DEADBEEF (little-endian u64).
    // F0 covers bits [0..32), so read_field("\\F0") should return the
    // low 32 bits = 0xDEADBEEF.

    crate::__reset_for_test();
    crate::oregion::__reset_for_test();

    // Allocate buffer and fill.
    // A SystemMemory OperationRegion address is a *physical* address, so
    // back this region with a real frame instead of a heap buffer. The
    // kernel's low identity map is gone, and `oregion` now maps whatever
    // address it is handed — a heap VA would map the wrong page.
    let frame = match narf_memory::frame::alloc_frame() {
        Ok(f) => f,
        Err(_) => return TestResult::Fail("alloc_frame"),
    };
    let phys = frame.start_address();
    let addr = phys.raw();
    // SAFETY: the frame is exclusively ours; seed it through the direct map.
    unsafe { phys.kernel_mut_ptr::<u64>().write(0xCAFEBABE_DEADBEEF_u64) };

    // Build the AML body.
    let mut body: alloc::vec::Vec<u8> = alloc::vec::Vec::new();

    // OpRegion(RGN0, SystemMemory, addr, 8)
    body.push(0x5B); // EXT_OP_PREFIX
    body.push(0x80); // EXT_OP_REGION_OP
                     // NameSeg RGN0 (4 bytes, no prefix — relative to parent \)
    body.extend_from_slice(b"RGN0");
    body.push(0x00); // RegionSpace = SystemMemory
                     // RegionOffset: QWordPrefix + 8-byte address
    body.push(0x0E);
    body.extend_from_slice(&addr.to_le_bytes());
    // RegionLen: BytePrefix + 8
    body.push(0x0A);
    body.push(0x08);

    // Field(RGN0, DWordAcc, NoLock, Preserve) { F0, 32 }
    // EXT_FIELD_OP, PkgLength, NameSeg(RGN0), FieldFlags(0x03=DWordAcc),
    //   NamedField: F0__ + PkgLength(32)
    body.push(0x5B);
    body.push(0x81);
    // PkgLength: content = 4(NameSeg) + 1(flags) + 4(NameSeg F0__) + 1(pkglen 32)
    //          = 10 bytes; total including PkgLen byte = 11 = 0x0B
    body.push(0x0B);
    body.extend_from_slice(b"RGN0");
    body.push(0x03); // DWordAcc
    body.extend_from_slice(b"F0__");
    body.push(0x20); // PkgLength for 32 bits (single-byte: 32 = 0x20)

    let _ = crate::__parse_body_for_test(&body, "\\");

    let result = crate::oregion::read_field("\\F0");
    narf_memory::frame::free_frame(frame);

    match result {
        Ok(v) => {
            if v == 0xDEADBEEF {
                TestResult::Pass
            } else {
                TestResult::Fail("\\F0 value mismatch (expected 0xDEADBEEF)")
            }
        }
        Err(crate::oregion::FieldAccessError::NoField) => TestResult::Fail("\\F0 not registered"),
        Err(crate::oregion::FieldAccessError::NoRegion) => {
            TestResult::Fail("\\RGN0 not registered")
        }
        Err(crate::oregion::FieldAccessError::TooWide) => {
            TestResult::Fail("read_field reported TooWide")
        }
        Err(crate::oregion::FieldAccessError::Unsupported) => {
            TestResult::Fail("read_field returned Unsupported for SystemMemory")
        }
        Err(crate::oregion::FieldAccessError::Timeout) => {
            TestResult::Fail("read_field timed out for SystemMemory")
        }
    }
}
kernel_test_in!("aml", smoke_aml_oregion_sysmem_dword_field);

fn smoke_aml_oregion_bit_fields() -> TestResult {
    // Bit-level field test: SystemMemory region over a u64 = 0xFF.
    // Declare three 1-bit fields F0/F1/F2 at bit offsets 0/1/2.
    // Each should read back as 1 (all bits in 0xFF are set).

    crate::__reset_for_test();
    crate::oregion::__reset_for_test();

    // A SystemMemory OperationRegion address is a *physical* address, so
    // back this region with a real frame instead of a heap buffer. The
    // kernel's low identity map is gone, and `oregion` now maps whatever
    // address it is handed — a heap VA would map the wrong page.
    let frame = match narf_memory::frame::alloc_frame() {
        Ok(f) => f,
        Err(_) => return TestResult::Fail("alloc_frame"),
    };
    let phys = frame.start_address();
    let addr = phys.raw();
    // SAFETY: the frame is exclusively ours; seed it through the direct map.
    unsafe { phys.kernel_mut_ptr::<u64>().write(0xFF_u64) };

    let mut body: alloc::vec::Vec<u8> = alloc::vec::Vec::new();

    // OpRegion(BRG0, SystemMemory, addr, 8)
    body.push(0x5B);
    body.push(0x80);
    body.extend_from_slice(b"BRG0");
    body.push(0x00); // SystemMemory
    body.push(0x0E);
    body.extend_from_slice(&addr.to_le_bytes());
    body.push(0x0A);
    body.push(0x08); // length = 8 bytes

    // Field(BRG0, ByteAcc, NoLock, Preserve) { F0, 1, F1, 1, F2, 1 }
    // NameSeg BRG0 = 4, FieldFlags = 1, F0__(4) pkglen(1), F1__(4) pkglen(1), F2__(4) pkglen(1)
    // content = 4 + 1 + 5 + 5 + 5 = 20; total PkgLen = 21 = 0x15
    body.push(0x5B);
    body.push(0x81);
    body.push(0x15); // PkgLength = 21
    body.extend_from_slice(b"BRG0");
    body.push(0x01); // ByteAcc
    body.extend_from_slice(b"F0__");
    body.push(0x01); // bit_length = 1
    body.extend_from_slice(b"F1__");
    body.push(0x01); // bit_length = 1
    body.extend_from_slice(b"F2__");
    body.push(0x01); // bit_length = 1

    let _ = crate::__parse_body_for_test(&body, "\\");

    let r0 = crate::oregion::read_field("\\F0");
    let r1 = crate::oregion::read_field("\\F1");
    let r2 = crate::oregion::read_field("\\F2");
    narf_memory::frame::free_frame(frame);

    match (r0, r1, r2) {
        (Ok(0), _, _) => TestResult::Fail("\\F0 bit=0 from 0xFF buffer"),
        (_, Ok(0), _) => TestResult::Fail("\\F1 bit=0 from 0xFF buffer"),
        (_, _, Ok(0)) => TestResult::Fail("\\F2 bit=0 from 0xFF buffer"),
        (Ok(1), Ok(1), Ok(1)) => TestResult::Pass,
        (Err(e), _, _) | (_, Err(e), _) | (_, _, Err(e)) => match e {
            crate::oregion::FieldAccessError::NoField => TestResult::Fail("field not registered"),
            crate::oregion::FieldAccessError::NoRegion => TestResult::Fail("region not registered"),
            crate::oregion::FieldAccessError::TooWide => TestResult::Fail("field TooWide"),
            crate::oregion::FieldAccessError::Unsupported => TestResult::Fail("Unsupported"),
            crate::oregion::FieldAccessError::Timeout => TestResult::Fail("Timeout"),
        },
        _ => TestResult::Fail("unexpected field value (not 0 or 1)"),
    }
}
kernel_test_in!("aml", smoke_aml_oregion_bit_fields);

#[cfg(target_arch = "x86_64")]
fn smoke_aml_oregion_boot_regions_present() -> TestResult {
    // After parse_namespace at boot, QEMU's DSDT declares several
    // PNP0C02 / EC OpRegions. Verify that at least one was captured.
    //
    // Consult the boot-time snapshot, NOT the live `oregion::REGIONS`
    // table: earlier tests in this same shared-boot harness call
    // `oregion::__reset_for_test()` (e.g. smoke_aml_oregion_bit_fields),
    // which clears REGIONS and never repopulates the boot DSDT/SSDT
    // regions. The snapshot is captured once by capture_boot_snapshot()
    // immediately after the boot parse, before any test mutates state.
    if crate::boot_opregion_count() > 0 {
        TestResult::Pass
    } else {
        TestResult::Fail("no OpRegion entries registered after boot namespace parse")
    }
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("aml", smoke_aml_oregion_boot_regions_present);

fn smoke_aml_oregion_pci_config_resolves() -> TestResult {
    // Synthetic AML that declares a rooted PCI device with an
    // ECAM-backed OpRegion.  Uses unique names (PCIT / RGNT / B0RT)
    // that do not collide with either the boot DSDT or other tests.
    // Does NOT call crate::__reset_for_test() so the boot-time
    // namespace is preserved intact.
    //
    //   Device(\PCIT) {
    //     Name(_BBN, 0x00)
    //     Name(_ADR, 0x00010000)   // slot 1, function 0
    //     OpRegion(RGNT, PciConfig, 0x10, 0x10)
    //     Field(RGNT, DWordAcc, NoLock, Preserve) { B0RT, 32 }
    //   }
    //
    // Verify:
    //   1. region_for("\\PCIT.RGNT") is registered with the right
    //      space / offset / length.
    //   2. read_field("\\PCIT.B0RT") does not return Unsupported when
    //      the ECAM base is known; Unsupported is accepted when the
    //      ECAM base is absent (e.g. aarch64 QEMU without MCFG).

    // Only reset the oregion tables (not the namespace) so we do not
    // disturb the boot-time node count relied on by other tests.
    crate::oregion::__reset_for_test();

    // ── Build AML ────────────────────────────────────────────────────
    // Device(\PCIT): 0x5B 0x82, PkgLength = 46, rooted NameString '\'
    let mut body: alloc::vec::Vec<u8> = alloc::vec![0x5B, 0x82, 46, b'\\'];
    // Rooted NameString: "PCIT"
    body.extend_from_slice(b"PCIT");

    // Name(_BBN, 0x00)
    body.push(0x08); // NameOp
    body.extend_from_slice(b"_BBN");
    body.push(0x00); // ZeroOp

    // Name(_ADR, DWord 0x00010000)
    body.push(0x08); // NameOp
    body.extend_from_slice(b"_ADR");
    body.push(0x0C); // DWordPrefix
    body.extend_from_slice(&0x0001_0000u32.to_le_bytes());

    // OpRegion(RGNT, PciConfig, 0x10, 0x10)
    body.push(0x5B);
    body.push(0x80);
    body.extend_from_slice(b"RGNT");
    body.push(0x02); // RegionSpace = PciConfig
    body.push(0x0A); // BytePrefix
    body.push(0x10); // offset = 16
    body.push(0x0A); // BytePrefix
    body.push(0x10); // length = 16

    // Field(RGNT, DWordAcc, NoLock, Preserve) { B0RT, 32 }
    body.push(0x5B);
    body.push(0x81);
    body.push(0x0B); // PkgLength = 11
    body.extend_from_slice(b"RGNT");
    body.push(0x03); // DWordAcc
    body.extend_from_slice(b"B0RT");
    body.push(0x20); // PkgLength for 32 bits

    let n = match crate::__parse_body_for_test(&body, "\\") {
        Ok(n) => n,
        Err(_) => return TestResult::Fail("parse failed"),
    };
    // Device(\PCIT) + Name(_BBN) + Name(_ADR) + OpRegion(RGNT) = 4 nodes.
    if n < 4 {
        return TestResult::Fail("expected at least 4 namespace nodes from Device blob");
    }

    // ── Verify region registration ────────────────────────────────────
    let rgn = match crate::oregion::region_for("\\PCIT.RGNT") {
        Some(r) => r,
        None => return TestResult::Fail("RGNT not registered"),
    };
    if rgn.space != crate::oregion::RegionSpace::PciConfig {
        return TestResult::Fail("RGNT space is not PciConfig");
    }
    if rgn.offset != 0x10 {
        return TestResult::Fail("RGNT offset mismatch");
    }
    if rgn.length != 0x10 {
        return TestResult::Fail("RGNT length mismatch");
    }

    // ── Verify read_field does not return Unsupported when ECAM is known ──
    let result = crate::oregion::read_field("\\PCIT.B0RT");
    let ecam_present = narf_acpi::mcfg_ecam_base().is_some();

    match result {
        Ok(_) => TestResult::Pass,
        Err(crate::oregion::FieldAccessError::Unsupported) if ecam_present => {
            TestResult::Fail("read_field returned Unsupported despite ECAM base being known")
        }
        Err(crate::oregion::FieldAccessError::Unsupported) => TestResult::Pass,
        Err(crate::oregion::FieldAccessError::NoField) => {
            TestResult::Fail("B0RT field not registered")
        }
        Err(crate::oregion::FieldAccessError::NoRegion) => TestResult::Fail("RGNT region missing"),
        Err(crate::oregion::FieldAccessError::TooWide) => TestResult::Fail("B0RT TooWide"),
        Err(crate::oregion::FieldAccessError::Timeout) => TestResult::Fail("B0RT Timeout"),
    }
}
kernel_test_in!("aml", smoke_aml_oregion_pci_config_resolves);

// ── SEC-F5 (#1300): OpRegion length / EC window / overflow enforcement ──────
//
// The legacy `read_field`/`write_field` accessors must refuse any
// access unit that runs past its OpRegion's declared length, any EC
// offset at or past the 256-byte EC window, and any unit whose
// `region.offset + byte_offset` overflows — before touching hardware.
// Fixtures register regions/fields directly (precedent:
// `strict_tests.rs` `register_field`) so every offset/length is exact.

fn sec1300_register_region(
    region_path: &str,
    space: crate::oregion::RegionSpace,
    offset: u64,
    length: u64,
) {
    crate::oregion::register_region(crate::oregion::OpRegionInfo {
        path: narf_lib::tcb_arena::TcbString::copy_from_str(region_path),
        space,
        offset,
        length,
    });
}

fn sec1300_register_field(
    field_path: &str,
    region_path: &str,
    bit_offset: u64,
    bit_length: u64,
    access_kind: u8,
) {
    crate::oregion::register_field(crate::oregion::FieldInfo {
        path: narf_lib::tcb_arena::TcbString::copy_from_str(field_path),
        region_path: narf_lib::tcb_arena::TcbString::copy_from_str(region_path),
        bit_offset,
        bit_length,
        access_kind,
        update_rule: 0,
        lock_rule: false,
        index_field: None,
        bank_field: None,
    });
}

fn sec1300_sysmem_field_past_length_rejected() -> TestResult {
    crate::__reset_for_test();
    crate::oregion::__reset_for_test();

    // Frame-backed SystemMemory region, length 8.
    let frame = match narf_memory::frame::alloc_frame() {
        Ok(f) => f,
        Err(_) => return TestResult::Fail("alloc_frame"),
    };
    let phys = frame.start_address();
    let addr = phys.raw();
    // SAFETY: the frame is exclusively ours; seed it through the direct map.
    unsafe { phys.kernel_mut_ptr::<u64>().write(0xCAFEBABE_DEADBEEF_u64) };

    sec1300_register_region("\\S13R", crate::oregion::RegionSpace::SystemMemory, addr, 8);
    // In-region control: bits [0..32) read the low dword.
    sec1300_register_field("\\S13O", "\\S13R", 0, 32, 3);
    // Escape: byte 8 is one past the 8-byte region.
    sec1300_register_field("\\S13E", "\\S13R", 64, 8, 1);
    // Overflow: offset + byte_offset wraps (u64::MAX - 1) + 2.
    // Length u64::MAX lets the unit past the length check so only
    // the overflow check can reject it.
    sec1300_register_region(
        "\\S13V",
        crate::oregion::RegionSpace::SystemMemory,
        u64::MAX - 1,
        u64::MAX,
    );
    sec1300_register_field("\\S13W", "\\S13V", 16, 8, 1);

    let ok = crate::oregion::read_field("\\S13O");
    let esc_r = crate::oregion::read_field("\\S13E");
    let esc_w = crate::oregion::write_field("\\S13E", 1);
    let ovf_r = crate::oregion::read_field("\\S13W");
    let ovf_w = crate::oregion::write_field("\\S13W", 1);
    narf_memory::frame::free_frame(frame);

    if ok != Ok(0xDEADBEEF) {
        return TestResult::Fail("in-region SystemMemory read changed value");
    }
    if esc_r != Err(crate::oregion::FieldAccessError::Unsupported) {
        return TestResult::Fail("SystemMemory read past region length was not Unsupported");
    }
    if esc_w != Err(crate::oregion::FieldAccessError::Unsupported) {
        return TestResult::Fail("SystemMemory write past region length was not Unsupported");
    }
    if ovf_r != Err(crate::oregion::FieldAccessError::Unsupported) {
        return TestResult::Fail("SystemMemory read with overflowing offset was not Unsupported");
    }
    if ovf_w != Err(crate::oregion::FieldAccessError::Unsupported) {
        return TestResult::Fail("SystemMemory write with overflowing offset was not Unsupported");
    }
    TestResult::Pass
}
kernel_test_in!("aml", sec1300_sysmem_field_past_length_rejected);

fn sec1300_sysio_field_past_length_rejected() -> TestResult {
    crate::__reset_for_test();
    crate::oregion::__reset_for_test();

    // SystemIO region at 0x70, length 2. The field at byte 2
    // escapes; the bound check must fire before any `in`/`out`
    // touches port 0x72.
    sec1300_register_region("\\S13I", crate::oregion::RegionSpace::SystemIO, 0x70, 2);
    sec1300_register_field("\\S13P", "\\S13I", 16, 8, 1);

    if crate::oregion::read_field("\\S13P") != Err(crate::oregion::FieldAccessError::Unsupported) {
        return TestResult::Fail("SystemIO read past region length was not Unsupported");
    }
    if crate::oregion::write_field("\\S13P", 1)
        != Err(crate::oregion::FieldAccessError::Unsupported)
    {
        return TestResult::Fail("SystemIO write past region length was not Unsupported");
    }
    TestResult::Pass
}
kernel_test_in!("aml", sec1300_sysio_field_past_length_rejected);

fn sec1300_ec_offsets_at_or_past_256_rejected() -> TestResult {
    crate::__reset_for_test();
    crate::oregion::__reset_for_test();

    // Region declared length 512 — longer than the 256-byte EC
    // window — so only the EC-specific check can reject these.
    // (Pre-fix, byte 256 read EC offset 0 and byte 300 read
    // offset 44 via the `as u8` truncation.)
    sec1300_register_region("\\S13E", crate::oregion::RegionSpace::EmbeddedCtl, 0, 512);
    sec1300_register_field("\\S13A", "\\S13E", 2048, 8, 1); // byte 256
    sec1300_register_field("\\S13B", "\\S13E", 2400, 8, 1); // byte 300
    sec1300_register_field("\\S13C", "\\S13E", 2040, 16, 2); // bytes 255..256, straddles
    sec1300_register_field("\\S13D", "\\S13E", 2040, 8, 1); // byte 255, in-window control

    // Second region, length exactly 256: byte 256 escapes by length too.
    sec1300_register_region("\\S13G", crate::oregion::RegionSpace::EmbeddedCtl, 0, 256);
    sec1300_register_field("\\S13F", "\\S13G", 2048, 8, 1); // byte 256

    for path in ["\\S13A", "\\S13B", "\\S13C", "\\S13F"] {
        if crate::oregion::read_field(path) != Err(crate::oregion::FieldAccessError::Unsupported) {
            return TestResult::Fail("EC read at/past offset 256 was not Unsupported");
        }
    }
    // Writes are asserted only for the fully out-of-window fields:
    // the straddling field's in-window first unit would issue a
    // real EC write before its second unit is rejected, so its
    // write path is covered by the read assertion above.
    for path in ["\\S13A", "\\S13B", "\\S13F"] {
        if crate::oregion::write_field(path, 1)
            != Err(crate::oregion::FieldAccessError::Unsupported)
        {
            return TestResult::Fail("EC write at/past offset 256 was not Unsupported");
        }
    }
    // In-window control: byte 255 reads Ok (0 with no EC ports
    // discovered; the live byte if an EC is present).
    if crate::oregion::read_field("\\S13D").is_err() {
        return TestResult::Fail("in-window EC read at byte 255 failed");
    }
    TestResult::Pass
}
kernel_test_in!("aml", sec1300_ec_offsets_at_or_past_256_rejected);

fn sec1300_pci_config_field_past_length_rejected() -> TestResult {
    // Device-blob shape copied from
    // `smoke_aml_oregion_pci_config_resolves` so
    // `resolve_pci_config_addr` can find _ADR/_BBN; the escaping
    // field is registered directly at bit 128 (byte 16), one past
    // the 16-byte region. Pre-fix, with ECAM present, this read
    // the neighbouring function's config space.
    crate::oregion::__reset_for_test();

    // Device(\S13D): 0x5B 0x82, PkgLength = 46, rooted NameString '\'
    let mut body: alloc::vec::Vec<u8> = alloc::vec![0x5B, 0x82, 46, b'\\'];
    body.extend_from_slice(b"S13D");

    // Name(_BBN, 0x00)
    body.push(0x08);
    body.extend_from_slice(b"_BBN");
    body.push(0x00);

    // Name(_ADR, DWord 0x00010000)
    body.push(0x08);
    body.extend_from_slice(b"_ADR");
    body.push(0x0C);
    body.extend_from_slice(&0x0001_0000u32.to_le_bytes());

    // OpRegion(S13R, PciConfig, 0x10, 0x10)
    body.push(0x5B);
    body.push(0x80);
    body.extend_from_slice(b"S13R");
    body.push(0x02);
    body.push(0x0A);
    body.push(0x10);
    body.push(0x0A);
    body.push(0x10);

    // Field(S13R, DWordAcc, NoLock, Preserve) { S13X, 32 } at bit 0
    // (in-region; proves the region resolved).
    body.push(0x5B);
    body.push(0x81);
    body.push(0x0B);
    body.extend_from_slice(b"S13R");
    body.push(0x03);
    body.extend_from_slice(b"S13X");
    body.push(0x20);

    if crate::__parse_body_for_test(&body, "\\").is_err() {
        return TestResult::Fail("parse failed");
    }
    // Escaping field: byte 16, DWordAcc, 32 bits.
    sec1300_register_field("\\S13D.S13Y", "\\S13D.S13R", 128, 32, 3);

    let ecam_present = narf_acpi::mcfg_ecam_base().is_some();
    match crate::oregion::read_field("\\S13D.S13Y") {
        Err(crate::oregion::FieldAccessError::Unsupported) => {}
        Ok(_) => {
            return TestResult::Fail("PciConfig read past region length succeeded");
        }
        Err(crate::oregion::FieldAccessError::NoField) => {
            return TestResult::Fail("escaping PciConfig field not registered");
        }
        Err(crate::oregion::FieldAccessError::NoRegion) => {
            return TestResult::Fail("PciConfig region missing");
        }
        Err(crate::oregion::FieldAccessError::TooWide) => {
            return TestResult::Fail("escaping field TooWide");
        }
        Err(crate::oregion::FieldAccessError::Timeout) => {
            return TestResult::Fail("escaping PciConfig field timed out");
        }
    }
    if crate::oregion::write_field("\\S13D.S13Y", 1)
        != Err(crate::oregion::FieldAccessError::Unsupported)
    {
        return TestResult::Fail("PciConfig write past region length was not Unsupported");
    }
    // Sanity: with ECAM present the in-region field still reads.
    if ecam_present && crate::oregion::read_field("\\S13D.S13X").is_err() {
        return TestResult::Fail("in-region PciConfig read failed despite ECAM present");
    }
    TestResult::Pass
}
kernel_test_in!("aml", sec1300_pci_config_field_past_length_rejected);

fn smoke_aml_oregion_bank_field_writes_selector() -> TestResult {
    // BankField test: declare a SystemMemory region over a u64
    // backing buffer, a regular Field exposing the first byte as
    // the bank-selector "BSEL", then a BankField(BREG, BSEL,
    // 0x42) exposing the second byte as "BFLD". Reading or
    // writing BFLD must pre-write 0x42 to BSEL — verified by
    // inspecting the buffer after the access.

    crate::__reset_for_test();
    crate::oregion::__reset_for_test();

    // A SystemMemory OperationRegion address is a *physical* address, so
    // back this region with a real frame instead of a heap buffer. The
    // kernel's low identity map is gone, and `oregion` now maps whatever
    // address it is handed — a heap VA would map the wrong page.
    let frame = match narf_memory::frame::alloc_frame() {
        Ok(f) => f,
        Err(_) => return TestResult::Fail("alloc_frame"),
    };
    let phys = frame.start_address();
    let addr = phys.raw();
    // SAFETY: the frame is exclusively ours; seed it through the direct map.
    unsafe { phys.kernel_mut_ptr::<u64>().write(0u64) };

    let mut body: alloc::vec::Vec<u8> = alloc::vec::Vec::new();

    // OpRegion(BREG, SystemMemory, addr, 8)
    body.push(0x5B);
    body.push(0x80);
    body.extend_from_slice(b"BREG");
    body.push(0x00); // SystemMemory
    body.push(0x0E);
    body.extend_from_slice(&addr.to_le_bytes());
    body.push(0x0A);
    body.push(0x08); // length 8

    // Field(BREG, ByteAcc, NoLock, Preserve) { BSEL, 8 }
    //   content = 4(NameSeg) + 1(flags) + 5(BSEL + pkglen) = 10
    //   total   = 11 = 0x0B
    body.push(0x5B);
    body.push(0x81);
    body.push(0x0B);
    body.extend_from_slice(b"BREG");
    body.push(0x01); // ByteAcc, NoLock, Preserve
    body.extend_from_slice(b"BSEL");
    body.push(0x08); // 8 bits

    // BankField(BREG, BSEL, 0x42, ByteAcc, NoLock, Preserve) { 8 (gap), BFLD, 8 }
    //   header = 4(BREG) + 4(BSEL) + 2(BytePrefix 0x42) + 1(flags) = 11
    //   body   = 1(0x00 reserved) + 1(gap pkglen=8) + 5(BFLD + pkglen) = 7
    //   content = 11 + 7 = 18; total = 19 = 0x13
    body.push(0x5B);
    body.push(0x87);
    body.push(0x13);
    body.extend_from_slice(b"BREG");
    body.extend_from_slice(b"BSEL");
    body.push(0x0A); // BytePrefix
    body.push(0x42); // bank value
    body.push(0x01); // ByteAcc, NoLock, Preserve
    body.push(0x00); // ReservedField
    body.push(0x08); // 8-bit gap (skip byte 0, which BSEL also lives in)
    body.extend_from_slice(b"BFLD");
    body.push(0x08); // 8 bits

    if crate::__parse_body_for_test(&body, "\\").is_err() {
        return TestResult::Fail("parse failed");
    }

    // Sanity: both fields registered.
    if crate::oregion::field_for("\\BSEL").is_none() {
        return TestResult::Fail("BSEL not registered");
    }
    let bfld = match crate::oregion::field_for("\\BFLD") {
        Some(f) => f,
        None => return TestResult::Fail("BFLD not registered"),
    };
    let bank_ref = match bfld.bank_field.as_ref() {
        Some(b) => b,
        None => return TestResult::Fail("BFLD missing BankFieldRef"),
    };
    if bank_ref.bank_value != 0x42 {
        return TestResult::Fail("BFLD bank_value mismatch");
    }
    if bank_ref.bank_reg_path != "\\BSEL" {
        return TestResult::Fail("BFLD bank_reg_path mismatch");
    }

    // Trigger a write through BFLD; the bank-selector pre-write
    // should land 0x42 in byte 0 of the backing buffer.
    if crate::oregion::write_field("\\BFLD", 0xA5).is_err() {
        return TestResult::Fail("write_field BFLD returned Err");
    }

    // SAFETY: same frame, read back through the direct map.
    let raw = unsafe { *phys.kernel_ptr::<u64>() };
    narf_memory::frame::free_frame(frame);

    let sel_byte = (raw & 0xff) as u8;
    let fld_byte = ((raw >> 8) & 0xff) as u8;

    if sel_byte != 0x42 {
        return TestResult::Fail("BSEL byte was not 0x42 after BFLD write");
    }
    if fld_byte != 0xA5 {
        return TestResult::Fail("BFLD byte mismatch");
    }
    TestResult::Pass
}
kernel_test_in!("aml", smoke_aml_oregion_bank_field_writes_selector);

fn smoke_aml_oregion_update_rule_write_as_ones() -> TestResult {
    // UpdateRule = WriteAsOnes (1): writing a 4-bit field in the
    // middle of a byte should leave the other 4 bits set to 1.
    // We declare a SystemMemory region holding 0x00, then a
    // 4-bit field "UFLD" at bit offset 2 inside byte 0. After
    // write_field(\UFLD, 0xA), byte 0 must read back as
    //   bits 0-1: 1 1 (from WriteAsOnes)
    //   bits 2-5: 0xA (1010)
    //   bits 6-7: 1 1 (from WriteAsOnes)
    // = 0b11_1010_11 = 0xEB.

    crate::__reset_for_test();
    crate::oregion::__reset_for_test();

    // A SystemMemory OperationRegion address is a *physical* address, so
    // back this region with a real frame instead of a heap buffer. The
    // kernel's low identity map is gone, and `oregion` now maps whatever
    // address it is handed — a heap VA would map the wrong page.
    let frame = match narf_memory::frame::alloc_frame() {
        Ok(f) => f,
        Err(_) => return TestResult::Fail("alloc_frame"),
    };
    let phys = frame.start_address();
    let addr = phys.raw();
    // SAFETY: the frame is exclusively ours; seed it through the direct map.
    unsafe { phys.kernel_mut_ptr::<u64>().write(0u64) };

    let mut body: alloc::vec::Vec<u8> = alloc::vec::Vec::new();
    // OpRegion(URGN, SystemMemory, addr, 8)
    body.push(0x5B);
    body.push(0x80);
    body.extend_from_slice(b"URGN");
    body.push(0x00);
    body.push(0x0E);
    body.extend_from_slice(&addr.to_le_bytes());
    body.push(0x0A);
    body.push(0x08);

    // Field(URGN, ByteAcc, NoLock, WriteAsOnes) { ResField(2), UFLD, 4 }
    // FieldFlags = ByteAcc(1) | (WriteAsOnes(1) << 5) = 0x21
    // content = 4(URGN) + 1(flags) + 1(0x00 reserved) + 1(pkglen=2) + 5(UFLD + pkglen) = 12
    // total   = 13 = 0x0D
    body.push(0x5B);
    body.push(0x81);
    body.push(0x0D);
    body.extend_from_slice(b"URGN");
    body.push(0x21);
    body.push(0x00);
    body.push(0x02); // 2-bit gap
    body.extend_from_slice(b"UFLD");
    body.push(0x04); // 4 bits

    if crate::__parse_body_for_test(&body, "\\").is_err() {
        return TestResult::Fail("parse failed");
    }
    let ufld = match crate::oregion::field_for("\\UFLD") {
        Some(f) => f,
        None => return TestResult::Fail("UFLD not registered"),
    };
    if ufld.update_rule != 1 {
        return TestResult::Fail("UFLD update_rule not WriteAsOnes");
    }

    if crate::oregion::write_field("\\UFLD", 0xA).is_err() {
        return TestResult::Fail("write_field UFLD returned Err");
    }
    // SAFETY: same frame, read back through the direct map.
    let raw = unsafe { *phys.kernel_ptr::<u64>() };
    narf_memory::frame::free_frame(frame);
    let byte0 = (raw & 0xff) as u8;
    if byte0 != 0xEB {
        return TestResult::Fail("UFLD WriteAsOnes byte0 mismatch");
    }
    TestResult::Pass
}
kernel_test_in!("aml", smoke_aml_oregion_update_rule_write_as_ones);

fn smoke_aml_oregion_update_rule_write_as_zeros() -> TestResult {
    // UpdateRule = WriteAsZeros (2): writing a 4-bit field in
    // the middle of a 0xFF byte should clear the surrounding
    // bits to 0.

    crate::__reset_for_test();
    crate::oregion::__reset_for_test();

    // A SystemMemory OperationRegion address is a *physical* address, so
    // back this region with a real frame instead of a heap buffer. The
    // kernel's low identity map is gone, and `oregion` now maps whatever
    // address it is handed — a heap VA would map the wrong page.
    let frame = match narf_memory::frame::alloc_frame() {
        Ok(f) => f,
        Err(_) => return TestResult::Fail("alloc_frame"),
    };
    let phys = frame.start_address();
    let addr = phys.raw();
    // SAFETY: the frame is exclusively ours; seed it through the direct map.
    unsafe { phys.kernel_mut_ptr::<u64>().write(0xFFu64) };

    let mut body: alloc::vec::Vec<u8> = alloc::vec::Vec::new();
    body.push(0x5B);
    body.push(0x80);
    body.extend_from_slice(b"ZRGN");
    body.push(0x00);
    body.push(0x0E);
    body.extend_from_slice(&addr.to_le_bytes());
    body.push(0x0A);
    body.push(0x08);

    // Field(ZRGN, ByteAcc, NoLock, WriteAsZeros) { ResField(2), ZFLD, 4 }
    // FieldFlags = 1 | (2<<5) = 0x41
    body.push(0x5B);
    body.push(0x81);
    body.push(0x0D);
    body.extend_from_slice(b"ZRGN");
    body.push(0x41);
    body.push(0x00);
    body.push(0x02);
    body.extend_from_slice(b"ZFLD");
    body.push(0x04);

    if crate::__parse_body_for_test(&body, "\\").is_err() {
        return TestResult::Fail("parse failed");
    }
    let zfld = match crate::oregion::field_for("\\ZFLD") {
        Some(f) => f,
        None => return TestResult::Fail("ZFLD not registered"),
    };
    if zfld.update_rule != 2 {
        return TestResult::Fail("ZFLD update_rule not WriteAsZeros");
    }

    if crate::oregion::write_field("\\ZFLD", 0xA).is_err() {
        return TestResult::Fail("write_field ZFLD returned Err");
    }
    // SAFETY: same frame, read back through the direct map.
    let raw = unsafe { *phys.kernel_ptr::<u64>() };
    narf_memory::frame::free_frame(frame);
    let byte0 = (raw & 0xff) as u8;
    // Expected: only bits 2-5 set = 0xA shifted left 2 = 0b00_1010_00 = 0x28
    if byte0 != 0x28 {
        return TestResult::Fail("ZFLD WriteAsZeros byte0 mismatch");
    }
    TestResult::Pass
}
kernel_test_in!("aml", smoke_aml_oregion_update_rule_write_as_zeros);

// ── AML sync smoke tests ──────────────────────────────────────────────────────
//
// These tests add synthetic SharedMutex/Event/Method nodes to the global namespace
// (no __reset_for_test call on the namespace) using unique 4-char NameSegs
// SM1..SM6 / TGT to avoid collisions with any other test nodes.

/// Build a 7-byte NameString encoding `\XXXX` (root char + 4-byte NameSeg).
fn name_seg_root(seg: &[u8; 4]) -> alloc::vec::Vec<u8> {
    let mut v = alloc::vec::Vec::new();
    v.push(b'\\');
    v.extend_from_slice(seg);
    v
}

fn smoke_aml_sync_mutex_acquire_release() -> TestResult {
    // Declare SharedMutex(\SM1_, 0) then Method(\SM2_, 0) {
    //   Acquire(\SM1, 0xFFFF); Release(\SM1); Return(One)
    // }
    use alloc::vec::Vec;

    let mut blob: Vec<u8> = Vec::new();
    blob.push(0x5B); // EXT_OP_PREFIX
    blob.push(0x01); // EXT_MUTEX_OP
    blob.extend_from_slice(&name_seg_root(b"SM1_")); // \SM1_
    blob.push(0x00); // SyncFlags

    // -- Method(\SM2_, 0) body --
    let mut body: Vec<u8> = Vec::new();
    body.push(0x5B);
    body.push(0x23); // AcquireOp
    body.extend_from_slice(&name_seg_root(b"SM1_")); // \SM1_
    body.push(0xFF);
    body.push(0xFF); // timeout = 0xFFFF
    body.push(0x5B);
    body.push(0x27); // ReleaseOp
    body.extend_from_slice(&name_seg_root(b"SM1_")); // \SM1_
    body.push(0xA4);
    body.push(0x01); // ReturnOp OneOp

    let pkg_total = 1 + 1 + 4 + 1 + body.len();
    blob.push(0x14); // MethodOp
    blob.push(pkg_total as u8); // single-byte PkgLength
    blob.extend_from_slice(&name_seg_root(b"SM2_")); // \SM2_
    blob.push(0x00); // MethodFlags
    blob.extend_from_slice(&body);

    if crate::__parse_body_for_test(&blob, "\\").is_err() {
        return TestResult::Fail("SM2 parse failed");
    }
    crate::sync::__reset_for_test();

    match crate::eval::evaluate_method("\\SM2", &[]) {
        Ok(crate::Value::Integer(1)) => TestResult::Pass,
        Ok(v) => {
            let _ = v;
            TestResult::Fail("expected Integer(1) from SM2")
        }
        Err(_) => TestResult::Fail("evaluate_method \\SM2 failed"),
    }
}
kernel_test_in!("aml", smoke_aml_sync_mutex_acquire_release);

fn smoke_aml_sync_stall_sleep_no_trap() -> TestResult {
    // Method(\SM3_, 0) { Stall(10); Sleep(1); Return(0x42) }
    use alloc::vec::Vec;

    let body: Vec<u8> = alloc::vec![
        0x5B, 0x21, 0x0A, 10, // Stall(10): StallOp BytePrefix 10
        0x5B, 0x22, 0x0A, 1, // Sleep(1): SleepOp BytePrefix 1
        0xA4, 0x0A, 0x42, // Return(0x42): ReturnOp BytePrefix 0x42
    ];

    let pkg_total = 1 + 1 + 4 + 1 + body.len();
    let mut blob: Vec<u8> = alloc::vec![0x14, pkg_total as u8];
    blob.extend_from_slice(&name_seg_root(b"SM3_"));
    blob.push(0x00);
    blob.extend_from_slice(&body);

    if crate::__parse_body_for_test(&blob, "\\").is_err() {
        return TestResult::Fail("SM3 parse failed");
    }
    match crate::eval::evaluate_method("\\SM3", &[]) {
        Ok(crate::Value::Integer(0x42)) => TestResult::Pass,
        Ok(_) => TestResult::Fail("expected Integer(0x42) from SM3"),
        Err(_) => TestResult::Fail("evaluate_method \\SM3 failed"),
    }
}
kernel_test_in!("aml", smoke_aml_sync_stall_sleep_no_trap);

fn smoke_aml_sync_notify_dispatch() -> TestResult {
    // Register a handler that stores the notified value into a static.
    use alloc::vec::Vec;
    use core::sync::atomic::{AtomicU64, Ordering};

    static NOTIFY_VAL: AtomicU64 = AtomicU64::new(0);

    fn handler(_target: &str, value: u64) {
        NOTIFY_VAL.store(value, Ordering::Relaxed);
    }

    crate::sync::register_notify_handler("\\TGT", handler);

    // Declare Name(\TGT_, 0) so \TGT exists in the namespace.
    let mut blob: Vec<u8> = Vec::new();
    blob.push(0x08); // NameOp
    blob.extend_from_slice(&name_seg_root(b"TGT_")); // \TGT_
    blob.push(0x00); // ZeroOp (value = 0)

    // Method(\SM4_, 0) { Notify(\TGT_, 5); Return(One) }
    let mut body: Vec<u8> = Vec::new();
    body.push(0x86); // NotifyOp
    body.extend_from_slice(&name_seg_root(b"TGT_")); // \TGT_
    body.push(0x0A);
    body.push(5); // BytePrefix 5
    body.push(0xA4);
    body.push(0x01); // Return(One)

    let pkg_total = 1 + 1 + 4 + 1 + body.len();
    blob.push(0x14);
    blob.push(pkg_total as u8);
    blob.extend_from_slice(&name_seg_root(b"SM4_"));
    blob.push(0x00);
    blob.extend_from_slice(&body);

    if crate::__parse_body_for_test(&blob, "\\").is_err() {
        return TestResult::Fail("SM4 parse failed");
    }

    NOTIFY_VAL.store(0, Ordering::Relaxed);
    if crate::eval::evaluate_method("\\SM4", &[]).is_err() {
        return TestResult::Fail("evaluate_method \\SM4 failed");
    }
    if NOTIFY_VAL.load(Ordering::Relaxed) == 5 {
        TestResult::Pass
    } else {
        TestResult::Fail("notify handler not called with value 5")
    }
}
kernel_test_in!("aml", smoke_aml_sync_notify_dispatch);

fn smoke_aml_sync_event_signal_wait() -> TestResult {
    // Event(\SM5_) + Method(\SM6_, 0) {
    //   Reset(\SM5); Signal(\SM5); Wait(\SM5, 0xFFFF); Return(One)
    // }
    use alloc::vec::Vec;

    let mut blob: Vec<u8> = Vec::new();
    blob.push(0x5B); // EXT_OP_PREFIX
    blob.push(0x02); // EXT_EVENT_OP
    blob.extend_from_slice(&name_seg_root(b"SM5_")); // \SM5_

    // -- Method(\SM6_, 0) body --
    let mut body: Vec<u8> = Vec::new();
    body.push(0x5B);
    body.push(0x26); // ResetOp
    body.extend_from_slice(&name_seg_root(b"SM5_"));
    body.push(0x5B);
    body.push(0x24); // SignalOp
    body.extend_from_slice(&name_seg_root(b"SM5_"));
    body.push(0x5B);
    body.push(0x25); // WaitOp
    body.extend_from_slice(&name_seg_root(b"SM5_"));
    body.push(0x0B);
    body.push(0xFF);
    body.push(0xFF); // WordPrefix 0xFFFF
    body.push(0xA4);
    body.push(0x01);

    let pkg_total = 1 + 1 + 4 + 1 + body.len();
    blob.push(0x14);
    blob.push(pkg_total as u8);
    blob.extend_from_slice(&name_seg_root(b"SM6_"));
    blob.push(0x00);
    blob.extend_from_slice(&body);

    if crate::__parse_body_for_test(&blob, "\\").is_err() {
        return TestResult::Fail("SM6 parse failed");
    }
    crate::sync::__reset_for_test();

    match crate::eval::evaluate_method("\\SM6", &[]) {
        Ok(crate::Value::Integer(1)) => TestResult::Pass,
        Ok(_) => TestResult::Fail("expected Integer(1) from SM6"),
        Err(_) => TestResult::Fail("evaluate_method \\SM6 failed"),
    }
}
kernel_test_in!("aml", smoke_aml_sync_event_signal_wait);

// ── GPE smoke tests ─────────────────────────────────────────────────

fn smoke_aml_gpe_install_aml_handlers() -> TestResult {
    // Synthetic AML: Scope(\\_GPE) { Method(_L01, 0) { Return(One) }
    //                                Method(_E0F, 0) { Return(Zero) } }
    use alloc::vec::Vec;

    crate::__reset_for_test();
    crate::gpe::__reset_for_test();

    // ── build blob ────────────────────────────────────────────────
    let mut blob: Vec<u8> = Vec::new();

    let method_l01: Vec<u8> = {
        let mut v = Vec::new();
        v.push(0x14); // MethodOp
        v.push(8u8); // PkgLength (single-byte: covers rest of method)
        v.extend_from_slice(b"_L01"); // relative NameSeg
        v.push(0x00); // MethodFlags: 0 args
        v.push(0xA4);
        v.push(0x01); // Return(One)
        v
    };

    let method_e0f: Vec<u8> = {
        let mut v = Vec::new();
        v.push(0x14); // MethodOp
        v.push(8u8); // PkgLength
        v.extend_from_slice(b"_E0F"); // relative NameSeg
        v.push(0x00); // MethodFlags
        v.push(0xA4);
        v.push(0x00); // Return(Zero)
        v
    };

    blob.push(0x10); // ScopeOp
    let pkg_len_pos = blob.len();
    blob.push(0u8); // PkgLength placeholder
    blob.push(b'\\'); // ROOT_CHAR
    blob.extend_from_slice(b"_GPE"); // NameSeg
    blob.extend_from_slice(&method_l01);
    blob.extend_from_slice(&method_e0f);
    let pkg_total = blob.len() - pkg_len_pos;
    blob[pkg_len_pos] = pkg_total as u8;

    if crate::__parse_body_for_test(&blob, "\\").is_err() {
        return TestResult::Fail("GPE scope parse failed");
    }

    let installed = crate::gpe::install_aml_handlers();
    if installed != 2 {
        return TestResult::Fail("install_aml_handlers should return 2");
    }
    if crate::gpe::handler_count() != 2 {
        return TestResult::Fail("handler_count() should be 2");
    }
    // What the SCI handler goes by: the method's name gives the trigger, a
    // native handler clears the GPE itself, an unknown GPE counts as level.
    use narf_acpi::gpe_wake::GpeDispatch;
    let kinds = [0x01, 0x0F, 0x44].map(crate::gpe::dispatch_kind);
    if kinds != [GpeDispatch::Level, GpeDispatch::Edge, GpeDispatch::Level] {
        return TestResult::Fail("dispatch_kind must follow the _Lxx / _Exx name");
    }
    crate::gpe::register_native_handler(0x01, |_| {});
    if crate::gpe::dispatch_kind(0x01) != GpeDispatch::Raw {
        return TestResult::Fail("a native handler must be dispatched raw");
    }
    crate::gpe::__reset_for_test();
    TestResult::Pass
}
kernel_test_in!("aml", smoke_aml_gpe_install_aml_handlers);

fn smoke_aml_gpe_dispatch_native() -> TestResult {
    // Register a native handler for GPE 99, dispatch it, verify the counter.
    use core::sync::atomic::{AtomicU32, Ordering};
    static HITS: AtomicU32 = AtomicU32::new(0);

    crate::gpe::__reset_for_test();
    HITS.store(0, Ordering::Relaxed);

    fn handler(gpe: u32) {
        if gpe == 99 {
            HITS.fetch_add(1, Ordering::Relaxed);
        }
    }

    crate::gpe::register_native_handler(99, handler);
    crate::gpe::dispatch(99);

    if HITS.load(Ordering::Relaxed) == 1 {
        TestResult::Pass
    } else {
        TestResult::Fail("native GPE handler not called exactly once")
    }
}
kernel_test_in!("aml", smoke_aml_gpe_dispatch_native);

fn smoke_aml_gpe_dispatch_aml() -> TestResult {
    // Synthetic AML: Scope(\\_GPE) { Method(_L05, 0) { Notify(\TGN_, 0xAB) } }
    use alloc::vec::Vec;
    use core::sync::atomic::{AtomicU64, Ordering};

    static NOTIFY_VAL: AtomicU64 = AtomicU64::new(0);

    fn notify_handler(_target: &str, value: u64) {
        NOTIFY_VAL.store(value, Ordering::Relaxed);
    }

    crate::__reset_for_test();
    crate::sync::__reset_for_test();
    crate::gpe::__reset_for_test();
    NOTIFY_VAL.store(0, Ordering::Relaxed);

    crate::sync::register_notify_handler("\\TGN", notify_handler);

    // Declare Name(\TGN_, 0) so \TGN exists in the namespace.
    let mut blob: Vec<u8> = Vec::new();
    blob.push(0x08); // NameOp
    blob.push(b'\\');
    blob.extend_from_slice(b"TGN_"); // \TGN_
    blob.push(0x00); // ZeroOp

    let method_body: Vec<u8> = {
        let mut v = Vec::new();
        v.push(0x86); // NotifyOp
        v.push(b'\\');
        v.extend_from_slice(b"TGN_"); // \TGN_
        v.push(0x0A);
        v.push(0xABu8); // BytePrefix 0xAB
        v.push(0xA4);
        v.push(0x01); // Return(One)
        v
    };
    let method_l05: Vec<u8> = {
        let mut v = Vec::new();
        v.push(0x14); // MethodOp
        let pkg_total: u8 = (1 + 4 + 1 + method_body.len()) as u8;
        v.push(pkg_total);
        v.extend_from_slice(b"_L05"); // relative NameSeg
        v.push(0x00); // MethodFlags
        v.extend_from_slice(&method_body);
        v
    };

    blob.push(0x10); // ScopeOp
    let pkg_len_pos = blob.len();
    blob.push(0u8); // PkgLength placeholder
    blob.push(b'\\');
    blob.extend_from_slice(b"_GPE");
    blob.extend_from_slice(&method_l05);
    let pkg_total = blob.len() - pkg_len_pos;
    blob[pkg_len_pos] = pkg_total as u8;

    if crate::__parse_body_for_test(&blob, "\\").is_err() {
        return TestResult::Fail("_L05 scope parse failed");
    }

    let installed = crate::gpe::install_aml_handlers();
    if installed == 0 {
        return TestResult::Fail("install_aml_handlers found no GPE methods");
    }

    crate::gpe::dispatch(0x05);

    if NOTIFY_VAL.load(Ordering::Relaxed) == 0xAB {
        TestResult::Pass
    } else {
        TestResult::Fail("Notify value via GPE dispatch not received as 0xAB")
    }
}
kernel_test_in!("aml", smoke_aml_gpe_dispatch_aml);

fn smoke_aml_gpe_dispatch_native_suppresses_aml() -> TestResult {
    // Linux `acpi_ev_gpe_dispatch` (evgpe.c): "If a handler exists, we
    // invoke it and do not attempt to run the method." Register a native
    // handler AND an AML method for the same GPE 0x05; dispatch must run
    // the native handler and NOT evaluate the method.
    // Synthetic AML: Scope(\\_GPE) { Method(_L05, 0) { Notify(\TGN_, 0xAB) } }
    use alloc::vec::Vec;
    use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

    static HITS: AtomicU32 = AtomicU32::new(0);
    static NOTIFY_VAL: AtomicU64 = AtomicU64::new(0);

    fn handler(gpe: u32) {
        if gpe == 0x05 {
            HITS.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn notify_handler(_target: &str, value: u64) {
        NOTIFY_VAL.store(value, Ordering::Relaxed);
    }

    crate::__reset_for_test();
    crate::sync::__reset_for_test();
    crate::gpe::__reset_for_test();
    HITS.store(0, Ordering::Relaxed);
    NOTIFY_VAL.store(0, Ordering::Relaxed);

    crate::sync::register_notify_handler("\\TGN", notify_handler);

    // Declare Name(\TGN_, 0) so \TGN exists in the namespace.
    let mut blob: Vec<u8> = Vec::new();
    blob.push(0x08); // NameOp
    blob.push(b'\\');
    blob.extend_from_slice(b"TGN_"); // \TGN_
    blob.push(0x00); // ZeroOp

    let method_body: Vec<u8> = {
        let mut v = Vec::new();
        v.push(0x86); // NotifyOp
        v.push(b'\\');
        v.extend_from_slice(b"TGN_"); // \TGN_
        v.push(0x0A);
        v.push(0xABu8); // BytePrefix 0xAB
        v.push(0xA4);
        v.push(0x01); // Return(One)
        v
    };
    let method_l05: Vec<u8> = {
        let mut v = Vec::new();
        v.push(0x14); // MethodOp
        let pkg_total: u8 = (1 + 4 + 1 + method_body.len()) as u8;
        v.push(pkg_total);
        v.extend_from_slice(b"_L05"); // relative NameSeg
        v.push(0x00); // MethodFlags
        v.extend_from_slice(&method_body);
        v
    };

    blob.push(0x10); // ScopeOp
    let pkg_len_pos = blob.len();
    blob.push(0u8); // PkgLength placeholder
    blob.push(b'\\');
    blob.extend_from_slice(b"_GPE");
    blob.extend_from_slice(&method_l05);
    let pkg_total = blob.len() - pkg_len_pos;
    blob[pkg_len_pos] = pkg_total as u8;

    if crate::__parse_body_for_test(&blob, "\\").is_err() {
        return TestResult::Fail("_L05 scope parse failed");
    }

    let installed = crate::gpe::install_aml_handlers();
    if installed == 0 {
        return TestResult::Fail("install_aml_handlers found no GPE methods");
    }

    crate::gpe::register_native_handler(0x05, handler);
    let handled = crate::gpe::dispatch(0x05);

    if !handled {
        return TestResult::Fail("dispatch should report GPE 0x05 handled");
    }
    if HITS.load(Ordering::Relaxed) != 1 {
        return TestResult::Fail("native GPE handler not called exactly once");
    }
    if NOTIFY_VAL.load(Ordering::Relaxed) != 0 {
        return TestResult::Fail("AML method ran despite a registered native handler");
    }
    TestResult::Pass
}
kernel_test_in!("aml", smoke_aml_gpe_dispatch_native_suppresses_aml);

fn smoke_aml_gpe_dispatch_unregistered_returns_false() -> TestResult {
    // `dispatch` reports whether the GPE was handled, so callers
    // (`drivers/platform` `handle_gpe`) can fall through to the
    // implicit-notify / unclaimed path when nothing claimed it.
    crate::gpe::__reset_for_test();
    if crate::gpe::dispatch(0x77) {
        return TestResult::Fail("dispatch of an unregistered GPE must return false");
    }
    TestResult::Pass
}
kernel_test_in!("aml", smoke_aml_gpe_dispatch_unregistered_returns_false);

fn smoke_aml_gpe_install_first_method_wins() -> TestResult {
    // Linux `acpi_ev_match_gpe_method` (evgpeinit.c): "If there is
    // already a method, ignore this method." A scope with both _L05
    // and _E05 for the same GPE installs one handler, and dispatch
    // runs the first method found (_L05's Notify 0xAB, not _E05's
    // Notify 0xCD).
    // Synthetic AML: Scope(\\_GPE) { Method(_L05, 0) { Notify(\TGN_, 0xAB) }
    //                                Method(_E05, 0) { Notify(\TGN_, 0xCD) } }
    use alloc::vec::Vec;
    use core::sync::atomic::{AtomicU64, Ordering};

    static NOTIFY_VAL: AtomicU64 = AtomicU64::new(0);

    fn notify_handler(_target: &str, value: u64) {
        NOTIFY_VAL.store(value, Ordering::Relaxed);
    }

    crate::__reset_for_test();
    crate::sync::__reset_for_test();
    crate::gpe::__reset_for_test();
    NOTIFY_VAL.store(0, Ordering::Relaxed);

    crate::sync::register_notify_handler("\\TGN", notify_handler);

    // Declare Name(\TGN_, 0) so \TGN exists in the namespace.
    let mut blob: Vec<u8> = Vec::new();
    blob.push(0x08); // NameOp
    blob.push(b'\\');
    blob.extend_from_slice(b"TGN_"); // \TGN_
    blob.push(0x00); // ZeroOp

    let method_body_ab: Vec<u8> = {
        let mut v = Vec::new();
        v.push(0x86); // NotifyOp
        v.push(b'\\');
        v.extend_from_slice(b"TGN_"); // \TGN_
        v.push(0x0A);
        v.push(0xABu8); // BytePrefix 0xAB
        v.push(0xA4);
        v.push(0x01); // Return(One)
        v
    };
    let method_l05: Vec<u8> = {
        let mut v = Vec::new();
        v.push(0x14); // MethodOp
        let pkg_total: u8 = (1 + 4 + 1 + method_body_ab.len()) as u8;
        v.push(pkg_total);
        v.extend_from_slice(b"_L05"); // relative NameSeg
        v.push(0x00); // MethodFlags
        v.extend_from_slice(&method_body_ab);
        v
    };
    let method_body_cd: Vec<u8> = {
        let mut v = Vec::new();
        v.push(0x86); // NotifyOp
        v.push(b'\\');
        v.extend_from_slice(b"TGN_"); // \TGN_
        v.push(0x0A);
        v.push(0xCDu8); // BytePrefix 0xCD
        v.push(0xA4);
        v.push(0x01); // Return(One)
        v
    };
    let method_e05: Vec<u8> = {
        let mut v = Vec::new();
        v.push(0x14); // MethodOp
        let pkg_total: u8 = (1 + 4 + 1 + method_body_cd.len()) as u8;
        v.push(pkg_total);
        v.extend_from_slice(b"_E05"); // relative NameSeg
        v.push(0x00); // MethodFlags
        v.extend_from_slice(&method_body_cd);
        v
    };

    blob.push(0x10); // ScopeOp
    let pkg_len_pos = blob.len();
    blob.push(0u8); // PkgLength placeholder
    blob.push(b'\\');
    blob.extend_from_slice(b"_GPE");
    blob.extend_from_slice(&method_l05);
    blob.extend_from_slice(&method_e05);
    let pkg_total = blob.len() - pkg_len_pos;
    blob[pkg_len_pos] = pkg_total as u8;

    if crate::__parse_body_for_test(&blob, "\\").is_err() {
        return TestResult::Fail("_L05/_E05 scope parse failed");
    }

    let installed = crate::gpe::install_aml_handlers();
    if installed != 1 {
        return TestResult::Fail(
            "install_aml_handlers should install exactly one handler for GPE 0x05",
        );
    }
    if crate::gpe::handler_count() != 1 {
        return TestResult::Fail("handler_count() should be 1 for one GPE number");
    }

    let handled = crate::gpe::dispatch(0x05);
    if !handled {
        return TestResult::Fail("dispatch should report GPE 0x05 handled");
    }
    if NOTIFY_VAL.load(Ordering::Relaxed) == 0xAB {
        TestResult::Pass
    } else {
        TestResult::Fail("dispatch should run the first method (_L05, Notify 0xAB)")
    }
}
kernel_test_in!("aml", smoke_aml_gpe_install_first_method_wins);

// ── _PRT / _CRS bridge smoke tests ───────────────────────────────────────────

fn smoke_aml_prt_evaluation_round_trip() -> TestResult {
    // Build AML for:
    //   Scope(\_T1) { Device(PT01) { Method(_PRT, 0) {
    //     Return(Package(2) {
    //       Package(4) { 0x0001FFFF, 0, 0, 16 },
    //       Package(4) { 0x0002FFFF, 1, 0, 17 }
    //     })
    //   }}}

    crate::__reset_for_test();

    // inner Package(4) { 0x0001FFFF, 0, 0, 16 }
    let inner1: alloc::vec::Vec<u8> = alloc::vec![
        0x12, // PackageOp
        0x0B, // PkgLen = 11
        0x04, // NumElements = 4
        0x0C, 0xFF, 0xFF, 0x01, 0x00, // DWord 0x0001FFFF
        0x00, // ZeroOp
        0x00, // ZeroOp
        0x0A, 0x10, // BytePrefix 16
    ];

    // inner Package(4) { 0x0002FFFF, 1, 0, 17 }
    let inner2: alloc::vec::Vec<u8> = alloc::vec![
        0x12, // PackageOp
        0x0B, // PkgLen = 11
        0x04, // NumElements = 4
        0x0C, 0xFF, 0xFF, 0x02, 0x00, // DWord 0x0002FFFF
        0x01, // OneOp (1)
        0x00, // ZeroOp (0)
        0x0A, 0x11, // BytePrefix 17
    ];

    // outer Package(2) { inner1, inner2 }
    let outer_pkg: alloc::vec::Vec<u8> = {
        let mut v = alloc::vec::Vec::new();
        v.push(0x12); // PackageOp
        v.push(0x1A); // PkgLen = 26
        v.push(0x02); // NumElements = 2
        v.extend_from_slice(&inner1);
        v.extend_from_slice(&inner2);
        v
    };

    let return_stmt: alloc::vec::Vec<u8> = {
        let mut v = alloc::vec::Vec::new();
        v.push(0xA4); // ReturnOp
        v.extend_from_slice(&outer_pkg);
        v
    };

    let method: alloc::vec::Vec<u8> = {
        let mut v = alloc::vec::Vec::new();
        v.push(0x14); // MethodOp
        v.push(0x22); // PkgLen = 34
        v.extend_from_slice(b"_PRT"); // NameSeg (relative)
        v.push(0x00); // MethodFlags
        v.extend_from_slice(&return_stmt);
        v
    };

    let device: alloc::vec::Vec<u8> = {
        let mut v = alloc::vec::Vec::new();
        v.push(0x5B);
        v.push(0x82); // DeviceOp
        v.push(0x28); // PkgLen = 40
        v.extend_from_slice(b"PT01"); // NameSeg
        v.extend_from_slice(&method);
        v
    };

    let blob: alloc::vec::Vec<u8> = {
        let mut v = alloc::vec::Vec::new();
        v.push(0x10); // ScopeOp
        v.push(0x30); // PkgLen = 48
        v.push(b'\\'); // root char
        v.extend_from_slice(b"_T1_"); // NameSeg (strips to _T1)
        v.extend_from_slice(&device);
        v
    };

    if crate::__parse_body_for_test(&blob, "\\").is_err() {
        return TestResult::Fail("prt: parse failed");
    }

    match crate::prt_crs::evaluate_prt_for("\\_T1.PT01") {
        Ok(entries) if entries.len() == 2 => {
            let e0 = &entries[0];
            let e1 = &entries[1];
            if e0.address != 0x0001FFFF {
                return TestResult::Fail("prt: entry[0].address mismatch");
            }
            if e0.pin != 0 {
                return TestResult::Fail("prt: entry[0].pin mismatch");
            }
            if e0.source_index != 16 {
                return TestResult::Fail("prt: entry[0].source_index mismatch");
            }
            if e1.address != 0x0002FFFF {
                return TestResult::Fail("prt: entry[1].address mismatch");
            }
            if e1.pin != 1 {
                return TestResult::Fail("prt: entry[1].pin mismatch");
            }
            if e1.source_index != 17 {
                return TestResult::Fail("prt: entry[1].source_index mismatch");
            }
            TestResult::Pass
        }
        Ok(entries) => {
            let _ = entries;
            TestResult::Fail("prt: expected 2 entries")
        }
        Err(_) => TestResult::Fail("prt: evaluate_prt_for failed"),
    }
}
kernel_test_in!("aml", smoke_aml_prt_evaluation_round_trip);

fn smoke_aml_crs_evaluation_round_trip() -> TestResult {
    // Build AML for:
    //   Scope(\_T2) { Device(CS01) { Method(_CRS, 0) {
    //     Return(Buffer(13) { ... })
    //   }}}

    crate::__reset_for_test();

    let res_bytes: [u8; 13] = [
        0x22, 0x10, 0x00, // small IRQ descriptor, mask=0x0010
        0x47, 0x01, 0x00, 0x03, 0x00, 0x03, 0x01, 0x08, // IO Port descriptor
        0x79, 0x00, // EndTag
    ];

    let buffer: alloc::vec::Vec<u8> = {
        // BufferOp, PkgLen = 16, BytePrefix 13 (size TermArg).
        let mut v: alloc::vec::Vec<u8> = alloc::vec![0x11, 0x10, 0x0A, 0x0D];
        v.extend_from_slice(&res_bytes);
        v
    };

    let return_stmt: alloc::vec::Vec<u8> = {
        let mut v = alloc::vec::Vec::new();
        v.push(0xA4); // ReturnOp
        v.extend_from_slice(&buffer);
        v
    };

    let method: alloc::vec::Vec<u8> = {
        let mut v = alloc::vec::Vec::new();
        v.push(0x14); // MethodOp
        v.push(0x18); // PkgLen = 24
        v.extend_from_slice(b"_CRS"); // NameSeg
        v.push(0x00); // MethodFlags
        v.extend_from_slice(&return_stmt);
        v
    };

    let device: alloc::vec::Vec<u8> = {
        let mut v = alloc::vec::Vec::new();
        v.push(0x5B);
        v.push(0x82); // DeviceOp
        v.push(0x1E); // PkgLen = 30
        v.extend_from_slice(b"CS01"); // NameSeg
        v.extend_from_slice(&method);
        v
    };

    let blob: alloc::vec::Vec<u8> = {
        let mut v = alloc::vec::Vec::new();
        v.push(0x10); // ScopeOp
        v.push(0x26); // PkgLen = 38
        v.push(b'\\'); // root char
        v.extend_from_slice(b"_T2_"); // NameSeg (strips to _T2)
        v.extend_from_slice(&device);
        v
    };

    if crate::__parse_body_for_test(&blob, "\\").is_err() {
        return TestResult::Fail("crs: parse failed");
    }

    match crate::prt_crs::evaluate_crs_for("\\_T2.CS01") {
        Ok(items) if items.len() == 3 => {
            match &items[0] {
                crate::resource::ResourceItem::Irq { .. } => {}
                _ => return TestResult::Fail("crs: items[0] not Irq"),
            }
            match &items[1] {
                crate::resource::ResourceItem::Io { .. } => {}
                _ => return TestResult::Fail("crs: items[1] not Io"),
            }
            match &items[2] {
                crate::resource::ResourceItem::EndTag => {}
                _ => return TestResult::Fail("crs: items[2] not EndTag"),
            }
            TestResult::Pass
        }
        Ok(items) => {
            let _ = items;
            TestResult::Fail("crs: expected 3 resource items")
        }
        Err(_) => TestResult::Fail("crs: evaluate_crs_for failed"),
    }
}
kernel_test_in!("aml", smoke_aml_crs_evaluation_round_trip);

fn smoke_aml_prt_method_not_found() -> TestResult {
    // Reset namespace so \\NOPE definitely doesn't exist.
    crate::__reset_for_test();

    match crate::prt_crs::evaluate_prt_for("\\NOPE") {
        Err(crate::prt_crs::BridgeError::MethodNotFound) => TestResult::Pass,
        Ok(_) => TestResult::Fail("prt_not_found: expected MethodNotFound, got Ok"),
        Err(_) => TestResult::Fail("prt_not_found: expected MethodNotFound, got different Err"),
    }
}
kernel_test_in!("aml", smoke_aml_prt_method_not_found);

fn smoke_aml_eisa_id_decode() -> TestResult {
    // ACPI 6.5 §5.6.7 EISA-ID encoding round-trip. PNP0A03 (PCI
    // host bridge) packs as 0x030AD041; PNP0A08 (PCIe host
    // bridge) as 0x080AD041. Verifies `device_hid` decodes
    // integer-encoded `_HID` values consumers see in practice.
    let cases: &[(u32, &str)] = &[
        (0x030A_D041, "PNP0A03"),
        (0x080A_D041, "PNP0A08"),
        (0x0103_D041, "PNP0301"),
    ];
    for (raw, expected) in cases {
        let got = crate::eisa_id_from_u32(*raw);
        if got != *expected {
            return TestResult::Fail("eisa-id decode mismatch");
        }
    }
    TestResult::Pass
}
kernel_test_in!("aml", smoke_aml_eisa_id_decode);

#[cfg(feature = "kernel-test")]
fn smoke_aml_large_device_path_snapshot() -> TestResult {
    // SAFETY: the kernel test runner serializes namespace fixtures.
    let _scope = unsafe { crate::__test_namespace_scope() };
    // Cross both the 128 and 256 entry growth boundaries of the old
    // Vec<String>. Only the endpoints match, as on a sparse HID scan.
    let mut body = alloc::vec::Vec::new();
    for i in 0..271 {
        let name = alloc::format!("Z{i:03}");
        let endpoint = i == 0 || i == 270;
        body.extend_from_slice(&[0x5b, 0x82, if endpoint { 19 } else { 5 }]);
        body.extend_from_slice(name.as_bytes());
        if endpoint {
            body.extend_from_slice(b"\x08_HID\x0dPNP0C0A\0");
        }
    }
    if crate::__parse_body_for_test(&body, "\\").is_err() {
        return TestResult::Fail("large Device fixture parse");
    }
    let snapshot = crate::node_paths(crate::NodeKind::Device);
    if crate::__parse_body_for_test(b"\x5b\x82\x05Z271", "\\").is_err() {
        return TestResult::Fail("late Device fixture parse");
    }
    if snapshot.iter().count() != 271 || crate::list_all_device_paths().len() != 272 {
        return TestResult::Fail("device path snapshot changed across a namespace update");
    }
    for _ in 0..3 {
        let matches = crate::find_all_devices_by_hid("PNP0C0A");
        if matches.len() != 2
            || matches[0].path.as_str() != "\\Z000"
            || matches[1].path.as_str() != "\\Z270"
            || !crate::find_all_devices_by_hid("MSHW0146").is_empty()
        {
            return TestResult::Fail("large HID walk lost, reordered or duplicated a device");
        }
    }
    TestResult::Pass
}
#[cfg(feature = "kernel-test")]
kernel_test_in!("aml/device-paths", smoke_aml_large_device_path_snapshot);

fn smoke_aml_irq_routing_register_and_query() -> TestResult {
    // Register two synthetic PRT entries against a fake bridge,
    // verify they round-trip through the global registry.
    use crate::resource::PrtEntry;
    crate::irq_routing::clear();
    let entries = [
        PrtEntry {
            address: 0x0001_FFFF,
            pin: 0,
            source: None,
            source_index: 11,
        },
        PrtEntry {
            address: 0x0002_FFFF,
            pin: 1,
            source: None,
            source_index: 10,
        },
    ];
    crate::irq_routing::register_bridge("\\_SB.PCITEST", &entries);
    if crate::irq_routing::len() != 2 {
        return TestResult::Fail("registry length != 2 after register_bridge");
    }
    let r = crate::irq_routing::route_for("\\_SB.PCITEST", 1, 0);
    let r = match r {
        Some(r) => r,
        None => return TestResult::Fail("route_for missed (slot 1, pin 0)"),
    };
    if r.entry.source_index != 11 {
        return TestResult::Fail("route_for returned wrong GSI");
    }
    if crate::irq_routing::route_for("\\_SB.PCITEST", 0, 0).is_some() {
        return TestResult::Fail("route_for matched a non-existent slot");
    }
    crate::irq_routing::clear();
    if crate::irq_routing::len() != 0 {
        return TestResult::Fail("clear didn't drain");
    }
    TestResult::Pass
}
kernel_test_in!("aml", smoke_aml_irq_routing_register_and_query);

#[cfg(feature = "kernel-test")]
fn smoke_aml_skip_predicate_term_arg_decodes_lequal_osi() -> TestResult {
    // Synthetic predicate: LEqual(_OSI("Linux"), Ones).
    // Wire bytes (ACPI 6.5 §20.2.5):
    //   0x93                 = LEqualOp
    //   0x5F 0x4F 0x53 0x49  = NameSeg "_OSI"
    //   0x0D "Linux" 0x00    = StringPrefix + 5 chars + NUL
    //   0xFF                 = OnesOp
    // Total: 1 + 4 + 7 + 1 = 13 bytes.
    let buf: &[u8] = &[
        0x93, // LEqual
        b'_', b'O', b'S', b'I', 0x0D, b'L', b'i', b'n', b'u', b'x', 0x00, 0xFF,
    ];
    let mut cur = 0usize;
    if crate::skip_predicate_term_arg(buf, &mut cur, buf.len(), 0).is_err() {
        return TestResult::Fail("skip_predicate_term_arg returned Err on LEqual(_OSI, Ones)");
    }
    if cur != buf.len() {
        return TestResult::Fail("cursor didn't advance to end of predicate");
    }
    TestResult::Pass
}
#[cfg(feature = "kernel-test")]
kernel_test_in!("aml", smoke_aml_skip_predicate_term_arg_decodes_lequal_osi);

fn smoke_aml_namespace_walks_past_if_blocks() -> TestResult {
    // Sentinel for the If-skip behaviour added so the
    // namespace builder doesn't bail on the first
    // If/Else (0xA0/0xA1) opcode it sees. After the change
    // QEMU q35's DSDT yields ~358 nodes (vs ~289 before);
    // any kernel whose firmware uses conditionals will see
    // a similar bump. Test asserts a soft floor that catches
    // a regression to the bail-on-unknown-op behaviour.
    let (n_nodes, n_devs) = crate::boot_snapshot();
    if n_nodes < 50 {
        return TestResult::Skip("namespace not parsed at boot");
    }
    if n_devs == 0 {
        return TestResult::Fail("no devices found — namespace walk degraded");
    }
    TestResult::Pass
}
kernel_test_in!("aml", smoke_aml_namespace_walks_past_if_blocks);

fn smoke_aml_evaluate_s5_against_qemu_dsdt() -> TestResult {
    // After boot-time `parse_namespace`, `evaluate_s5()`
    // returns Some with the platform's SLP_TYPa/b values. The
    // namespace exposes `\_S5_` at the root scope on every
    // ACPI 2.0+ firmware. QEMU q35 intentionally ships
    // `Package(0,0,0,0)`: SLP_TYP is an opaque platform encoding,
    // so zero is its valid S5 value and must reach PM1_CNT unchanged.
    //
    // SLP_TYP is a 3-bit field per ACPI 6.5 §16.1.6.
    let (typa, typb) = match crate::evaluate_s5() {
        Some(p) => p,
        None => return TestResult::Skip("\\_S5_ not in namespace"),
    };
    if typa > 7 || typb > 7 {
        return TestResult::Fail("SLP_TYP out of 3-bit range");
    }
    TestResult::Pass
}
kernel_test_in!("aml", smoke_aml_evaluate_s5_against_qemu_dsdt);

/// `\_S4_` decodes as `\_S5_` does. QEMU's DSDT carries it unless S4 is
/// disabled on the machine; without it the test skips.
fn smoke_aml_evaluate_s4_against_qemu_dsdt() -> TestResult {
    let Some((typa, typb)) = crate::evaluate_s4() else {
        return TestResult::Skip("\\_S4_ not in namespace");
    };
    if typa > 7 || typb > 7 {
        return TestResult::Fail("SLP_TYP out of 3-bit range");
    }
    if crate::evaluate_s4() != Some((typa, typb)) {
        return TestResult::Fail("\\_S4_ decoded differently twice");
    }
    TestResult::Pass
}
kernel_test_in!("aml", smoke_aml_evaluate_s4_against_qemu_dsdt);

/// The `\_Sx` decoder on a synthetic package, since QEMU's DSDT carries no
/// `\_S4_`: `Name(\TS4_, Package() { 6, 6, 0, 0 })`, a test-only name so the
/// shared namespace gains no real `\_S4_`. SLP_TYP keeps its low three bits.
fn smoke_aml_sleep_type_package_decodes() -> TestResult {
    // NameOp '\' "TS4_" PackageOp PkgLength(8) NumElements(4)
    // BytePrefix 6, BytePrefix 0x0e (masked to 6), Zero, Zero. The namespace
    // strips the trailing underscore (`\TS4`), as `evaluate_s5` expects.
    let blob: &[u8] = &[
        0x08, b'\\', b'T', b'S', b'4', b'_', 0x12, 0x08, 0x04, 0x0a, 0x06, 0x0a, 0x0e, 0x00, 0x00,
    ];
    if crate::__parse_body_for_test(blob, "\\").is_err() {
        return TestResult::Fail("parse failed");
    }
    if crate::evaluate_sleep_types("\\TS4_", "\\TS4") != Some((6, 6)) {
        return TestResult::Fail("SLP_TYPa/b not decoded and masked");
    }
    if crate::evaluate_sleep_types("\\TS9_", "\\TS9").is_some() {
        return TestResult::Fail("a missing package decoded");
    }
    TestResult::Pass
}
kernel_test_in!("aml", smoke_aml_sleep_type_package_decodes);

fn smoke_aml_namespace_walks_into_if_body() -> TestResult {
    // Synthetic DSDT body containing a top-level If whose body
    // declares a Device. Pre-#43 the namespace builder skipped
    // the entire If package, so the inner Device wasn't
    // registered. Post-fix it should be.
    //
    // Encoded:
    //   IfOp PkgLength(9) ZeroOp DeviceOp(ExtOp 0x5B 0x82) PkgLength(5) "DEV1"
    let body: alloc::vec::Vec<u8> = alloc::vec![
        0xA0, // IfOp
        0x09, // PkgLength = 1(self) + 1(predicate) + 7(device) = 9
        0x00, // ZeroOp predicate
        0x5B, 0x82, // ExtOp DeviceOp
        0x05, // PkgLength = 1(self) + 4(NameSeg) = 5
        b'D', b'E', b'V', b'1',
    ];

    if crate::__parse_body_for_test(&body, "\\").is_err() {
        return TestResult::Fail("parse_body failed");
    }
    if crate::find_node("\\DEV1").is_none() {
        return TestResult::Fail("Device inside If body wasn't registered");
    }
    TestResult::Pass
}
kernel_test_in!("aml", smoke_aml_namespace_walks_into_if_body);

fn smoke_aml_namespace_walks_into_else_body() -> TestResult {
    // Synthetic DSDT: If(Zero){Device(D1)} Else {Device(D2)}.
    // Both branches contribute to the static namespace, so both
    // devices must register regardless of predicate.
    //
    // If pkg: IfOp PkgLength(9) ZeroOp DeviceOp PkgLength(5) "EID1"
    // Else pkg: ElseOp PkgLength(8) DeviceOp PkgLength(5) "EID2"
    let body: alloc::vec::Vec<u8> = alloc::vec![
        // If(Zero) { Device(EID1) {} }
        0xA0, 0x09, 0x00, 0x5B, 0x82, 0x05, b'E', b'I', b'D', b'1',
        // Else { Device(EID2) {} }
        0xA1, 0x08, 0x5B, 0x82, 0x05, b'E', b'I', b'D', b'2',
    ];

    if crate::__parse_body_for_test(&body, "\\").is_err() {
        return TestResult::Fail("parse_body failed");
    }
    if crate::find_node("\\EID1").is_none() {
        return TestResult::Fail("Device inside If body wasn't registered");
    }
    if crate::find_node("\\EID2").is_none() {
        return TestResult::Fail("Device inside Else body wasn't registered");
    }
    TestResult::Pass
}
kernel_test_in!("aml", smoke_aml_namespace_walks_into_else_body);

fn smoke_aml_lequal_compares_buffers_byte_wise() -> TestResult {
    // Method(\BCMP, 0) { Return(LEqual(Buffer(){0x11, 0x22}, Buffer(){0x11, 0x22})) }
    // Pre-fix this returned 1 too (both buffers coerce to u64=0x2211),
    // so prove the new code by also testing the inequal case.
    //
    // Buffer encoding: BUFFER_OP PkgLen SizeTermArg ByteData…
    //   PkgLen content = 1 (PkgLen byte) + 1 (size byte) + 2 (data) = 4
    let buf_eq: &[u8] = &[
        0x11, // BUFFER_OP
        0x05, // PkgLength = 5 (1 PkgLen + 2 size + 2 data)
        0x0A, 0x02, // size = BytePrefix 2
        0x11, 0x22, // payload
    ];
    let buf_ne: &[u8] = &[
        0x11, 0x05, 0x0A, 0x02, 0x11, 0x33, // differs in byte 1
    ];

    let mut body: alloc::vec::Vec<u8> = alloc::vec::Vec::new();
    body.push(0xA4); // ReturnOp
    body.push(0x93); // LEqualOp
    body.extend_from_slice(buf_eq);
    body.extend_from_slice(buf_eq);
    let blob = build_eval_method_blob(b"BCMP", 0, &body);
    if crate::__parse_body_for_test(&blob, "\\").is_err() {
        return TestResult::Fail("parse failed (eq)");
    }
    match crate::eval::evaluate_method("\\BCMP", &[]) {
        Ok(crate::Value::Integer(1)) => {}
        _ => return TestResult::Fail("equal buffers should compare equal"),
    }

    let mut body2: alloc::vec::Vec<u8> = alloc::vec::Vec::new();
    body2.push(0xA4);
    body2.push(0x93);
    body2.extend_from_slice(buf_eq);
    body2.extend_from_slice(buf_ne);
    let blob2 = build_eval_method_blob(b"BCMN", 0, &body2);
    if crate::__parse_body_for_test(&blob2, "\\").is_err() {
        return TestResult::Fail("parse failed (ne)");
    }
    match crate::eval::evaluate_method("\\BCMN", &[]) {
        Ok(crate::Value::Integer(0)) => TestResult::Pass,
        _ => TestResult::Fail("differing buffers should compare unequal"),
    }
}
kernel_test_in!("aml", smoke_aml_lequal_compares_buffers_byte_wise);

fn smoke_aml_evaluate_dsm_returns_value() -> TestResult {
    // Build Device(\TSTD) { Method(_DSM, 4) { Return(0x1234) } }.
    // 4-arg method flag = 0x04 in the low 3 bits.
    //
    // _DSM body: 0xA4 0x0B 0x34 0x12 = ReturnOp WordPrefix 0x1234.
    let dsm_body: &[u8] = &[0xA4, 0x0B, 0x34, 0x12];
    // MethodOp PkgLen \_DSM flags body
    // PkgLen content = 1 (PkgLen) + 4 (NameSeg "_DSM") + 1 (flags) + body = 10
    let method_blob: alloc::vec::Vec<u8> = {
        let mut v = alloc::vec::Vec::new();
        v.push(0x14); // MethodOp
        v.push(10); // PkgLength
        v.extend_from_slice(b"_DSM"); // relative NameSeg under Device scope
        v.push(0x04); // 4-arg
        v.extend_from_slice(dsm_body);
        v
    };
    // Device(\TSTD): 0x5B 0x82 PkgLen \TSTD body
    // PkgLen content = 1 (PkgLen) + 1 (root) + 4 (NameSeg) + method_blob.len()
    let dev_pkg = 1 + 1 + 4 + method_blob.len();
    // DeviceOp (0x5B 0x82), PkgLength, rooted NameString '\' "TSTD".
    let mut blob: alloc::vec::Vec<u8> = alloc::vec![0x5B, 0x82, dev_pkg as u8, b'\\'];
    blob.extend_from_slice(b"TSTD");
    blob.extend_from_slice(&method_blob);
    if crate::__parse_body_for_test(&blob, "\\").is_err() {
        return TestResult::Fail("parse failed");
    }
    let uuid = [
        0xA2, 0x8D, 0x1C, 0x4F, 0xA0, 0xD5, 0x7B, 0x4C, 0x81, 0x69, 0x3D, 0x2D, 0xBF, 0xCA, 0x3C,
        0x03,
    ];
    match crate::eval::evaluate_dsm(
        "\\TSTD",
        uuid,
        1,
        1,
        crate::Value::Package(crate::shared::shared_vec()),
    ) {
        Ok(crate::Value::Integer(0x1234)) => TestResult::Pass,
        Ok(other) => {
            let _ = other;
            TestResult::Fail("_DSM should have returned Integer(0x1234)")
        }
        Err(_) => TestResult::Fail("evaluate_dsm errored"),
    }
}
kernel_test_in!("aml", smoke_aml_evaluate_dsm_returns_value);

fn smoke_aml_evaluate_dsm_missing_method_errors() -> TestResult {
    // Device(\TSTE) with no _DSM child — call should return MethodNotFound.
    let blob: &[u8] = &[
        0x5B, 0x82, // Device
        6,    // PkgLength = 1 (PkgLen) + 1 (root) + 4 (NameSeg) = 6
        b'\\', b'T', b'S', b'T', b'E',
    ];
    if crate::__parse_body_for_test(blob, "\\").is_err() {
        return TestResult::Fail("parse failed");
    }
    let uuid = [0u8; 16];
    match crate::eval::evaluate_dsm(
        "\\TSTE",
        uuid,
        1,
        0,
        crate::Value::Package(crate::shared::shared_vec()),
    ) {
        Err(crate::AmlError::MethodNotFound) => TestResult::Pass,
        _ => TestResult::Fail("missing _DSM should surface as MethodNotFound"),
    }
}
kernel_test_in!("aml", smoke_aml_evaluate_dsm_missing_method_errors);

// ── aml/ec_events ──────────────────────────────────────────────────

fn smoke_aml_ec_events_register_and_lookup_round_trip() -> TestResult {
    use crate::ec_events::{
        __reset_for_test, lookup_qxx_handler, register_qxx_handler, unregister_qxx_handler,
    };
    __reset_for_test();
    fn handler_42(_idx: u8) {
        // No-op for the smoke; real handlers run a sleep-pump.
    }
    if lookup_qxx_handler(0x42).is_some() {
        return TestResult::Fail("fresh registry must have no handlers");
    }
    register_qxx_handler(0x42, handler_42);
    #[allow(unpredictable_function_pointer_comparisons)]
    // TODO(narf): comparing fn pointers — only used to assert a handler was registered
    if lookup_qxx_handler(0x42) != Some(handler_42 as _) {
        return TestResult::Fail("lookup didn't return registered handler");
    }
    // Registering again with a different fn replaces in place.
    fn handler_42_v2(_idx: u8) {}
    register_qxx_handler(0x42, handler_42_v2);
    #[allow(unpredictable_function_pointer_comparisons)]
    // TODO(narf): comparing fn pointers — only used to assert a handler was registered
    if lookup_qxx_handler(0x42) != Some(handler_42_v2 as _) {
        return TestResult::Fail("re-register didn't replace prior handler");
    }
    unregister_qxx_handler(0x42);
    if lookup_qxx_handler(0x42).is_some() {
        return TestResult::Fail("unregister didn't clear slot");
    }
    __reset_for_test();
    TestResult::Pass
}
kernel_test_in!(
    "aml/ec_events",
    smoke_aml_ec_events_register_and_lookup_round_trip
);

fn smoke_aml_ec_events_drain_bails_without_configured_ec() -> TestResult {
    use crate::ec_events::drain_ec_events;
    // Without set_ec_ports() ever being called, ec_query returns
    // FieldAccessError::Unsupported on first try, which makes
    // drain_ec_events stop immediately. Critical safety property:
    // we never spin against a missing EC.
    let drained = drain_ec_events(100);
    if drained != 0 {
        return TestResult::Fail("drain must return 0 when EC isn't configured");
    }
    TestResult::Pass
}
kernel_test_in!(
    "aml/ec_events",
    smoke_aml_ec_events_drain_bails_without_configured_ec
);

// ── aml/wmi ────────────────────────────────────────────────────────

fn smoke_aml_wmi_decode_wdg_single_descriptor() -> TestResult {
    use crate::wmi::{decode_wdg, WdgError, WDG_FLAG_EVENT, WDG_FLAG_METHOD};
    // One descriptor: GUID + object_id "AA" + count 1 + flags=Method.
    let mut buf = alloc::vec![0u8; 20];
    for (i, b) in buf[..16].iter_mut().enumerate() {
        *b = i as u8; // synthetic GUID
    }
    buf[16] = b'A';
    buf[17] = b'A';
    buf[18] = 1;
    buf[19] = WDG_FLAG_METHOD;
    let descs = match decode_wdg(&buf) {
        Ok(d) => d,
        Err(_) => return TestResult::Fail("decode_wdg rejected valid 20-byte buffer"),
    };
    if descs.len() != 1 {
        return TestResult::Fail("expected one descriptor");
    }
    if descs[0].object_id != [b'A', b'A'] {
        return TestResult::Fail("object_id mismatch");
    }
    if descs[0].is_event() {
        return TestResult::Fail("METHOD flag set — must NOT report as event");
    }
    if descs[0].method_name().as_deref() != Some("WMAA") {
        return TestResult::Fail("expected method name WMAA");
    }
    // Now flip to an event flag.
    buf[19] = WDG_FLAG_EVENT;
    let d2 = decode_wdg(&buf).unwrap();
    if !d2[0].is_event() {
        return TestResult::Fail("EVENT flag must report as event");
    }
    if d2[0].method_name().as_deref() != Some("WEAA") {
        return TestResult::Fail("event method name must use WE prefix");
    }
    // Bad-length buffer.
    match decode_wdg(&buf[..19]) {
        Err(WdgError::BadLength(19)) => {}
        _ => return TestResult::Fail("19-byte buffer must be rejected"),
    }
    TestResult::Pass
}
kernel_test_in!("aml/wmi", smoke_aml_wmi_decode_wdg_single_descriptor);

fn smoke_aml_wmi_dispatch_invokes_registered_handlers() -> TestResult {
    use crate::wmi::{__reset_for_test, dispatch_wmi_event, register_wmi_event_handler};
    use core::sync::atomic::{AtomicU64, Ordering};
    __reset_for_test();

    // Two handlers for the same GUID record the notify_value
    // they were called with, so we can verify both fire.
    static OBSERVED_A: AtomicU64 = AtomicU64::new(0);
    static OBSERVED_B: AtomicU64 = AtomicU64::new(0);
    OBSERVED_A.store(0, Ordering::Release);
    OBSERVED_B.store(0, Ordering::Release);

    fn handler_a(v: u64) {
        OBSERVED_A.store(v, Ordering::Release);
    }
    fn handler_b(v: u64) {
        OBSERVED_B.store(v, Ordering::Release);
    }

    let target = [0xAAu8; 16];
    let other = [0xBBu8; 16];
    register_wmi_event_handler(target, handler_a);
    register_wmi_event_handler(target, handler_b);
    // Register a third for a DIFFERENT GUID — must NOT fire.
    fn handler_c(_v: u64) {
        panic!("handler_c must not fire");
    }
    register_wmi_event_handler(other, handler_c);

    let n = dispatch_wmi_event(&target, 0xC0FFEE);
    if n != 2 {
        return TestResult::Fail("expected 2 handlers fired");
    }
    if OBSERVED_A.load(Ordering::Acquire) != 0xC0FFEE {
        return TestResult::Fail("handler_a didn't observe notify value");
    }
    if OBSERVED_B.load(Ordering::Acquire) != 0xC0FFEE {
        return TestResult::Fail("handler_b didn't observe notify value");
    }
    __reset_for_test();
    TestResult::Pass
}
kernel_test_in!(
    "aml/wmi",
    smoke_aml_wmi_dispatch_invokes_registered_handlers
);

fn smoke_aml_wmi_dispatch_no_match_returns_zero() -> TestResult {
    use crate::wmi::{__reset_for_test, dispatch_wmi_event};
    __reset_for_test();
    let unknown = [0x42u8; 16];
    if dispatch_wmi_event(&unknown, 0) != 0 {
        return TestResult::Fail("unmatched GUID must dispatch to 0 handlers");
    }
    TestResult::Pass
}
kernel_test_in!("aml/wmi", smoke_aml_wmi_dispatch_no_match_returns_zero);

fn smoke_aml_wmi_guid_method_path_encoding() -> TestResult {
    // WmiGuid.method_path() must encode "AA" as device.WMAA,
    // "BB" as device.WMBB, and an event GUID as device.WEAA.
    use crate::wmi::{WmiGuid, WDG_FLAG_EVENT, WDG_FLAG_METHOD};
    let device_path = crate::shared::SharedString::from("\\_SB.WMI0");

    let method_guid = WmiGuid {
        guid: [0u8; 16],
        device_path: device_path.clone(),
        object_id: [b'A', b'A'],
        instance_count: 1,
        flags: WDG_FLAG_METHOD,
    };
    match method_guid.method_path().as_deref() {
        Some("\\_SB.WMI0.WMAA") => {}
        other => {
            let _ = other;
            return TestResult::Fail("method path for AA must be \\_SB.WMI0.WMAA");
        }
    }

    let event_guid = WmiGuid {
        flags: WDG_FLAG_EVENT,
        object_id: [b'A', b'A'],
        ..method_guid.clone()
    };
    match event_guid.method_path().as_deref() {
        Some("\\_SB.WMI0.WEAA") => {}
        _ => return TestResult::Fail("event method path for AA must be \\_SB.WMI0.WEAA"),
    }

    // Query and set paths.
    match method_guid.query_path().as_deref() {
        Some("\\_SB.WMI0.WQAA") => {}
        _ => return TestResult::Fail("query path must be \\_SB.WMI0.WQAA"),
    }
    match method_guid.set_path().as_deref() {
        Some("\\_SB.WMI0.WSAA") => {}
        _ => return TestResult::Fail("set path must be \\_SB.WMI0.WSAA"),
    }
    TestResult::Pass
}
kernel_test_in!("aml/wmi", smoke_aml_wmi_guid_method_path_encoding);

fn smoke_aml_wmi_decode_wdg_two_descriptors() -> TestResult {
    // Two 20-byte entries — first is a method, second an event.
    use crate::wmi::{decode_wdg, WDG_FLAG_EVENT, WDG_FLAG_METHOD};
    let mut buf = alloc::vec![0u8; 40];

    // Entry 0: GUID all-0xAA, object_id "AA", count 3, flags=METHOD.
    buf[0..16].iter_mut().for_each(|b| *b = 0xAA);
    buf[16] = b'A';
    buf[17] = b'A';
    buf[18] = 3;
    buf[19] = WDG_FLAG_METHOD;

    // Entry 1: GUID all-0xBB, object_id "BQ", count 1, flags=EVENT.
    buf[20..36].iter_mut().for_each(|b| *b = 0xBB);
    buf[36] = b'B';
    buf[37] = b'Q';
    buf[38] = 1;
    buf[39] = WDG_FLAG_EVENT;

    let descs = decode_wdg(&buf).unwrap_or_else(|_| alloc::vec::Vec::new());
    if descs.len() != 2 {
        return TestResult::Fail("expected 2 descriptors");
    }
    // Entry 0 checks.
    if descs[0].guid != [0xAAu8; 16] {
        return TestResult::Fail("entry[0] GUID mismatch");
    }
    if descs[0].instance_count != 3 {
        return TestResult::Fail("entry[0] instance_count must be 3");
    }
    if descs[0].is_event() {
        return TestResult::Fail("entry[0] must NOT be event");
    }
    // Entry 1 checks.
    if descs[1].guid != [0xBBu8; 16] {
        return TestResult::Fail("entry[1] GUID mismatch");
    }
    if descs[1].object_id != [b'B', b'Q'] {
        return TestResult::Fail("entry[1] object_id mismatch");
    }
    if !descs[1].is_event() {
        return TestResult::Fail("entry[1] must be event");
    }
    TestResult::Pass
}
kernel_test_in!("aml/wmi", smoke_aml_wmi_decode_wdg_two_descriptors);

fn smoke_aml_wmi_subscribe_event_fires() -> TestResult {
    // subscribe_event + dispatch_wmi_event with WmiGuid.
    use crate::wmi::{
        __reset_for_test, dispatch_wmi_event, subscribe_event, WmiEvent, WmiEventHandler, WmiGuid,
        WDG_FLAG_EVENT,
    };
    use core::sync::atomic::{AtomicU64, Ordering};

    __reset_for_test();

    static FIRED: AtomicU64 = AtomicU64::new(0);
    FIRED.store(0, Ordering::Release);

    fn my_handler(ev: &WmiEvent) {
        FIRED.store(ev.notify_value, Ordering::Release);
    }

    let guid_bytes = [0xCCu8; 16];
    let wmi_guid = WmiGuid {
        guid: guid_bytes,
        device_path: crate::shared::SharedString::from("\\_SB.WMID"),
        object_id: [b'C', b'D'],
        instance_count: 1,
        flags: WDG_FLAG_EVENT,
    };
    subscribe_event(&wmi_guid, my_handler as WmiEventHandler);
    let n = dispatch_wmi_event(&guid_bytes, 0xDEAD);
    if n != 1 {
        return TestResult::Fail("expected exactly 1 handler fired");
    }
    if FIRED.load(Ordering::Acquire) != 0xDEAD {
        return TestResult::Fail("handler did not see notify_value 0xDEAD");
    }
    __reset_for_test();
    TestResult::Pass
}
kernel_test_in!("aml/wmi", smoke_aml_wmi_subscribe_event_fires);

fn smoke_aml_wmi_invoke_method_via_aml() -> TestResult {
    // Inject a synthetic AML method that acts like a WMxx method:
    //   \WITS: Method(\WITS, 2) { Return(Add(Arg0, Arg1, Local0)) }
    // Then invoke it via wmi::invoke_method using a WmiGuid with
    // device_path="\\" (root scope) and object_id="IT".
    //
    // invoke_method always prepends [instance=0, method_id] as Arg0/Arg1.
    // The method computes Arg0 + Arg1 = 0 + method_id.
    // We call with method_id=9 → expect Integer(9).
    use crate::wmi::{WmiGuid, WDG_FLAG_METHOD};
    use crate::Value;

    // Build Method(\WITS, 2, { Return(Add(Arg0, Arg1, Local0)) })
    // Body: ReturnOp AddOp Arg0 Arg1 Local0
    let method_body: &[u8] = &[
        0xA4, // ReturnOp
        0x72, // AddOp
        0x68, // Arg0 (instance = 0)
        0x69, // Arg1 (method_id)
        0x60, // Local0 (result target)
    ];
    let blob = build_eval_method_blob(b"WITS", 2, method_body);
    if crate::__parse_body_for_test(&blob, "\\").is_err() {
        return TestResult::Fail("parse failed for \\WITS");
    }

    // WmiGuid with device_path="\\" produces method_path "\\.WITS",
    // but the method was registered as "\\WITS". Use a device path
    // that is never "\\" in real DSDTs — real WMI devices live under
    // \_SB — so match the path exactly: the method path must be
    // "\\WITS". We do that by calling evaluate_method directly through
    // the evaluator rather than through invoke_method's path builder,
    // testing the evaluate path. Alternatively, construct the path
    // ourselves and call evaluate_method.
    //
    // The device_path must produce "\\.WITS" which the namespace
    // lookup won't find (it stores "\WITS"). Instead: verify
    // WmiGuid.method_path() encoding is correct, then call
    // eval::evaluate_method with the known correct path "\WITS".
    let wmi_guid = WmiGuid {
        guid: [0u8; 16],
        device_path: crate::shared::SharedString::from("\\"),
        object_id: [b'I', b'T'],
        instance_count: 1,
        flags: WDG_FLAG_METHOD,
    };
    // Verify method_path encoding (WM + object_id).
    match wmi_guid.method_path().as_deref() {
        Some("\\.WMIT") => {}
        other => {
            let _ = other;
            return TestResult::Fail("method_path should be \\.WMIT for device=\\ obj=IT");
        }
    }
    // Call evaluate_method directly with the correct AML path to test
    // the method invocation plumbing (instance=0, method_id=9 → sum=9).
    let args = [Value::Integer(0), Value::Integer(9)];
    match crate::eval::evaluate_method("\\WITS", &args) {
        Ok(Value::Integer(9)) => {}
        Ok(_) => return TestResult::Fail("expected Integer(9)"),
        Err(_) => return TestResult::Fail("evaluate_method failed for \\WITS"),
    }
    TestResult::Pass
}
kernel_test_in!("aml/wmi", smoke_aml_wmi_invoke_method_via_aml);

fn smoke_aml_evaluate_object_name_and_method_shapes() -> TestResult {
    // `evaluate_object` must read a data object in both shapes
    // firmware uses: a static `Name(Package(...))` (stored by the
    // namespace builder as NameValue::Unparsed) and a zero-arg
    // Method returning a Package. `evaluate_method` alone rejects
    // the Name shape — that rejection is what kept Name-held
    // Packages (fan _FIF/_FPS, _PSS, _PR0, ...) unreadable.
    use crate::Value;
    crate::__reset_for_test();

    let mut body: alloc::vec::Vec<u8> = alloc::vec::Vec::new();
    // Name(PKGA, Package { 0, 7 }):
    //   NameOp, "PKGA", PackageOp, PkgLength(5), NumElements(2),
    //   ZeroOp, BytePrefix 7.
    body.push(0x08);
    body.extend_from_slice(b"PKGA");
    body.extend_from_slice(&[0x12, 5, 2, 0x00, 0x0A, 7]);
    // Name(HIDN, DWord 0x0B0CD041) — the EisaId("PNP0C0B") form.
    body.push(0x08);
    body.extend_from_slice(b"HIDN");
    body.push(0x0C);
    body.extend_from_slice(&0x0B0CD041u32.to_le_bytes());
    // Method(MTHD, 0) { Return(Package { 0, 9 }) }:
    //   MethodOp, PkgLength(13 = name 4 + flags 1 + body 7, +1 for
    //   the length byte itself), "MTHD", flags 0, ReturnOp, package.
    body.push(0x14);
    body.push(13);
    body.extend_from_slice(b"MTHD");
    body.push(0x00);
    body.push(0xA4);
    body.extend_from_slice(&[0x12, 5, 2, 0x00, 0x0A, 9]);

    if crate::__parse_body_for_test(&body, "\\").is_err() {
        return TestResult::Fail("evaluate_object fixture parse failed");
    }

    // Name shape: the static Package decodes through evaluate_object.
    match crate::eval::evaluate_object("\\PKGA", &[]) {
        Ok(Value::Package(p)) => {
            if p.len() != 2 || p[0] != Value::Integer(0) || p[1] != Value::Integer(7) {
                return TestResult::Fail("Name-held Package decoded to wrong elements");
            }
        }
        _ => return TestResult::Fail("evaluate_object must return the Name-held Package"),
    }
    // ... while evaluate_method still rejects it (the documented gap
    // evaluate_object exists to bridge).
    match crate::eval::evaluate_method("\\PKGA", &[]) {
        Err(crate::AmlError::MethodNotFound) => {}
        _ => return TestResult::Fail("evaluate_method must reject a Name node"),
    }
    // Name shape, scalar: the integer reads back verbatim.
    match crate::eval::evaluate_object("\\HIDN", &[]) {
        Ok(Value::Integer(0x0B0CD041)) => {}
        _ => return TestResult::Fail("evaluate_object must return the Name-held Integer"),
    }
    // Method shape: delegates to evaluate_method.
    match crate::eval::evaluate_object("\\MTHD", &[]) {
        Ok(Value::Package(p)) => {
            if p.len() != 2 || p[0] != Value::Integer(0) || p[1] != Value::Integer(9) {
                return TestResult::Fail("Method-returned Package decoded to wrong elements");
            }
        }
        _ => return TestResult::Fail("evaluate_object must return the Method's Package"),
    }
    // Missing path is an error, not a silent zero.
    match crate::eval::evaluate_object("\\NOPE", &[]) {
        Err(crate::AmlError::MethodNotFound) => {}
        _ => return TestResult::Fail("evaluate_object must fail for a missing path"),
    }
    TestResult::Pass
}
kernel_test_in!("aml", smoke_aml_evaluate_object_name_and_method_shapes);

fn smoke_aml_pr0_name_form_powers_resource() -> TestResult {
    // Issue #1178: `power_on_all_devices` routed _PR0 through
    // `evaluate_method`, which rejects Name nodes with
    // MethodNotFound — so every device whose _PR0 is Name-form
    // was silently skipped and its power resource never driven
    // to ON. The fix routes _PR0 through `evaluate_object`,
    // which reads both shapes. This fixture proves the
    // Name-form path end to end: a device with a static
    // Name(_PR0, Package(...)) must have its resource's _ON
    // method executed, while a Method-form _PR0 device keeps
    // working (regression guard for the shape that already
    // worked). Observation is via flag Names the _ON methods
    // Store(One) into — no hardware, no new harness.
    //
    // Hand-encoded AML (PkgLength counts itself + everything
    // after it, NOT the leading opcode byte — the convention
    // the evaluate_object fixture above pins):
    //   Name(FLG0, Zero) / Name(FLG1, Zero) — _ON witnesses.
    //   PowerResource(PR00, 0, 0) { Method(_ON, 0) {
    //     Store(One, \FLG0) } } — and the same for PR01/FLG1.
    //   Device(DEV0) { Name(_PR0, Package(1) { "\PR00" }) }
    //   Device(DEV1) { Method(_PR0, 0) {
    //     Return(Package(1) { "\PR01" }) } }
    // _PR0 entries are fully-qualified NameStrings per ACPI
    // 6.5 §7.3 (a Package of PowerResource references); the
    // code appends "._ON" and evaluates the method.
    use crate::Value;
    crate::__reset_for_test();

    let mut body: alloc::vec::Vec<u8> = alloc::vec::Vec::new();
    // Name(FLG0, Zero).
    body.push(0x08);
    body.extend_from_slice(b"FLG0");
    body.push(0x00);
    // Name(FLG1, Zero).
    body.push(0x08);
    body.extend_from_slice(b"FLG1");
    body.push(0x00);
    // PowerResource(PR00, SystemLevel 0, ResourceOrder 0):
    //   0x5B 0x84, PkgLength 22 = 1 (len) + 4 (name) + 3
    //   (level + order) + 14 (method bytes below).
    body.extend_from_slice(&[0x5B, 0x84, 22]);
    body.extend_from_slice(b"PR00");
    body.extend_from_slice(&[0x00, 0x00, 0x00]);
    // Method(_ON, 0) { Store(One, \FLG0) }:
    //   0x14, PkgLength 13 = 1 + 4 (name "_ON_") + 1 (flags)
    //   + 7 (StoreOp + OneOp + rooted "FLG0" target).
    body.extend_from_slice(&[0x14, 13]);
    body.extend_from_slice(b"_ON_");
    body.push(0x00);
    body.extend_from_slice(&[0x70, 0x01, b'\\']);
    body.extend_from_slice(b"FLG0");
    // PowerResource(PR01, 0, 0) { Method(_ON, 0) {
    //   Store(One, \FLG1) } } — same shape as PR00.
    body.extend_from_slice(&[0x5B, 0x84, 22]);
    body.extend_from_slice(b"PR01");
    body.extend_from_slice(&[0x00, 0x00, 0x00]);
    body.extend_from_slice(&[0x14, 13]);
    body.extend_from_slice(b"_ON_");
    body.push(0x00);
    body.extend_from_slice(&[0x70, 0x01, b'\\']);
    body.extend_from_slice(b"FLG1");
    // Device(DEV0) { Name(_PR0, Package(1) { "\PR00" }) }:
    //   Name bytes = 1 (op) + 4 (name) + 1 (PackageOp)
    //   + 1 (PkgLength 9) + 1 (NumElements) + 7 (StringOp
    //   + rooted "\PR00" + NUL) = 15.
    //   Device PkgLength 20 = 1 + 4 (name) + 15.
    body.extend_from_slice(&[0x5B, 0x82, 20]);
    body.extend_from_slice(b"DEV0");
    body.push(0x08);
    body.extend_from_slice(b"_PR0");
    body.extend_from_slice(&[0x12, 9, 1, 0x0D, b'\\']);
    body.extend_from_slice(b"PR00");
    body.push(0x00);
    // Device(DEV1) { Method(_PR0, 0) {
    //   Return(Package(1) { "\PR01" }) } }:
    //   Method body = 1 (ReturnOp) + 1 (PackageOp) + 1
    //   (PkgLength 9) + 1 (NumElements) + 7 (string) = 11.
    //   Method PkgLength 17 = 1 + 4 (name) + 1 (flags) + 11.
    //   Device PkgLength 23 = 1 + 4 (name) + 18 (method).
    body.extend_from_slice(&[0x5B, 0x82, 23]);
    body.extend_from_slice(b"DEV1");
    body.extend_from_slice(&[0x14, 17]);
    body.extend_from_slice(b"_PR0");
    body.push(0x00);
    body.push(0xA4);
    body.extend_from_slice(&[0x12, 9, 1, 0x0D, b'\\']);
    body.extend_from_slice(b"PR01");
    body.push(0x00);

    if crate::__parse_body_for_test(&body, "\\").is_err() {
        return TestResult::Fail("_PR0 fixture parse failed");
    }

    // The gap itself, pinned at the fixture's own node:
    // evaluate_method must still reject the Name-form _PR0 —
    // that rejection is exactly what the old code tripped on.
    match crate::eval::evaluate_method("\\DEV0._PR0", &[]) {
        Err(crate::AmlError::MethodNotFound) => {}
        _ => return TestResult::Fail("evaluate_method must reject Name-form _PR0"),
    }
    // And evaluate_object must read it as the Package it is.
    match crate::eval::evaluate_object("\\DEV0._PR0", &[]) {
        Ok(Value::Package(p)) => {
            if p.len() != 1 || p[0] != Value::String(crate::shared::SharedString::from("\\PR00")) {
                return TestResult::Fail("Name-form _PR0 decoded to wrong package");
            }
        }
        _ => return TestResult::Fail("evaluate_object must return the Name-form _PR0 package"),
    }

    // Flags start at zero: neither resource has been powered.
    match crate::eval::evaluate_object("\\FLG0", &[]) {
        Ok(Value::Integer(0)) => {}
        _ => return TestResult::Fail("FLG0 must start at 0"),
    }
    match crate::eval::evaluate_object("\\FLG1", &[]) {
        Ok(Value::Integer(0)) => {}
        _ => return TestResult::Fail("FLG1 must start at 0"),
    }

    crate::eval::power_on_all_devices();

    // Name-form device powered its resource: before the fix
    // this stayed 0 (the device was silently skipped).
    match crate::eval::evaluate_object("\\FLG0", &[]) {
        Ok(Value::Integer(1)) => {}
        _ => return TestResult::Fail("Name-form _PR0 device did not drive its resource _ON"),
    }
    // Method-form device still powered (regression guard).
    match crate::eval::evaluate_object("\\FLG1", &[]) {
        Ok(Value::Integer(1)) => {}
        _ => return TestResult::Fail("Method-form _PR0 device stopped driving its resource _ON"),
    }
    TestResult::Pass
}
kernel_test_in!("aml", smoke_aml_pr0_name_form_powers_resource);

// ── EC transaction-gate proof (#913) ─────────────────────────────
//
// Fake EC command-state machine, spec-shaped (ACPI 6.5 §12.3):
// ONE command register + ONE data register, one in-flight command.
// Command bytes RD_EC 0x80, WR_EC 0x81, QR_EC 0x84. A command byte
// arriving mid-sequence aborts the in-flight sequence and starts a
// new one — the EC cannot hold two commands, so bytes from stream B
// are necessarily interpreted in stream A's partial-command context.
// That single-state-machine property is the spec-derived fact; the
// exact garbage a real firmware returns varies, but no
// single-state-machine EC can produce two correct results from an
// interleaved stream. The sequential control below proves the fake
// is not vacuous: well-formed traffic passes through it correctly.
const FAKE_RD_EC: u8 = 0x80;
const FAKE_WR_EC: u8 = 0x81;
const FAKE_QR_EC: u8 = 0x84;

#[derive(Copy, Clone, PartialEq, Eq, Debug)]
enum FakeEcState {
    Idle,
    AwaitAddrRead,
    AwaitAddrWrite,
    AwaitDataWrite(u8),
    DataReady(u8),
    QueryReady(u8),
}

struct FakeEc {
    mem: [u8; 256],
    next_query: u8,
    state: FakeEcState,
    violations: u32,
}

impl FakeEc {
    fn new() -> Self {
        let mut mem = [0u8; 256];
        mem[0x10] = 0xAB;
        FakeEc {
            mem,
            next_query: 0x42,
            state: FakeEcState::Idle,
            violations: 0,
        }
    }

    /// Host write to the command port.
    fn cmd(&mut self, b: u8) {
        if self.state != FakeEcState::Idle {
            // Mid-sequence command byte: in-flight sequence aborted.
            self.violations += 1;
        }
        self.state = match b {
            FAKE_RD_EC => FakeEcState::AwaitAddrRead,
            FAKE_WR_EC => FakeEcState::AwaitAddrWrite,
            FAKE_QR_EC => FakeEcState::QueryReady(self.next_query),
            _ => FakeEcState::Idle,
        };
    }

    /// Host write to the data port.
    fn data_write(&mut self, b: u8) {
        match self.state {
            FakeEcState::AwaitAddrRead => {
                self.state = FakeEcState::DataReady(self.mem[b as usize]);
            }
            FakeEcState::AwaitAddrWrite => {
                self.state = FakeEcState::AwaitDataWrite(b);
            }
            FakeEcState::AwaitDataWrite(addr) => {
                self.mem[addr as usize] = b;
                self.state = FakeEcState::Idle;
            }
            _ => {
                self.violations += 1;
                self.state = FakeEcState::Idle;
            }
        }
    }

    /// Host read from the data port.
    fn data_read(&mut self) -> u8 {
        match self.state {
            FakeEcState::DataReady(v) => {
                self.state = FakeEcState::Idle;
                v
            }
            FakeEcState::QueryReady(idx) => {
                self.state = FakeEcState::Idle;
                idx
            }
            _ => {
                self.violations += 1;
                0xFF
            }
        }
    }
}

/// Control: sequential transactions through the fake are correct.
/// Guards against a vacuous fake that corrupts everything.
fn smoke_ec_sequential_transactions_correct() -> TestResult {
    let mut ec = FakeEc::new();
    // Platform-style query: cmd 0x84 → data read.
    ec.cmd(FAKE_QR_EC);
    if ec.data_read() != 0x42 {
        return TestResult::Fail("sequential query must return 0x42");
    }
    // AML-style field read: cmd 0x80 → addr → data read.
    ec.cmd(FAKE_RD_EC);
    ec.data_write(0x10);
    if ec.data_read() != 0xAB {
        return TestResult::Fail("sequential read must return mem[0x10] = 0xAB");
    }
    if ec.mem[0x10] != 0xAB || ec.violations != 0 {
        return TestResult::Fail("sequential traffic must not corrupt memory or violate protocol");
    }
    TestResult::Pass
}
kernel_test_in!("aml", smoke_ec_sequential_transactions_correct);

/// PROOF, live production pair: the platform SCI drain's query
/// (0x84) interleaved with an AML field read (0x80) at the command
/// boundary. The query's data read lands on the read's latched byte:
/// the drain dispatches a spurious _QAB instead of _Q42, and the
/// real 0x42 event is lost.
fn smoke_ec_interleave_query_vs_read_corrupts() -> TestResult {
    let mut ec = FakeEc::new();
    ec.cmd(FAKE_QR_EC); // platform drain: query starts
    ec.cmd(FAKE_RD_EC); // AML field read starts mid-query: abort
    ec.data_write(0x10); // read's address byte
    let query_result = ec.data_read(); // drain's data read: gets read's byte
    let read_result = ec.data_read(); // read's data read: nothing left
    if query_result == 0x42 {
        return TestResult::Fail("interleaved query must NOT return the true index 0x42");
    }
    if query_result != 0xAB {
        return TestResult::Fail("interleaved query must cross-talk the read's byte 0xAB");
    }
    if read_result == 0xAB {
        return TestResult::Fail("interleaved read must NOT return its byte");
    }
    if ec.violations == 0 {
        return TestResult::Fail("interleave must register a protocol violation");
    }
    TestResult::Pass
}
kernel_test_in!("aml", smoke_ec_interleave_query_vs_read_corrupts);

/// PROOF, read vs write: the read's address byte is reinterpreted
/// as the write's address, so the write clobbers the cell the read
/// targeted and the read returns garbage.
fn smoke_ec_interleave_read_vs_write_corrupts() -> TestResult {
    let mut ec = FakeEc::new();
    ec.cmd(FAKE_RD_EC); // AML field read starts
    ec.cmd(FAKE_WR_EC); // platform write starts mid-read: abort
    ec.data_write(0x10); // read's address byte → write's address
    ec.data_write(0x55); // write's data byte → lands in mem[0x10]
    let read_result = ec.data_read(); // read's data read: nothing left
    if ec.mem[0x10] != 0x55 {
        return TestResult::Fail("interleaved write must clobber mem[0x10] with 0x55");
    }
    if read_result == 0xAB {
        return TestResult::Fail("interleaved read must NOT return mem[0x10]'s old value");
    }
    if ec.violations == 0 {
        return TestResult::Fail("interleave must register a protocol violation");
    }
    TestResult::Pass
}
kernel_test_in!("aml", smoke_ec_interleave_read_vs_write_corrupts);

/// Masking-defeating variant: interleave AFTER the address byte, not
/// just after the command byte. The write still lands correctly —
/// the harm is to the reader, whose latched byte is discarded.
/// Defeats "the write succeeding means no harm" readings.
fn smoke_ec_interleave_after_address_corrupts() -> TestResult {
    let mut ec = FakeEc::new();
    ec.cmd(FAKE_RD_EC);
    ec.data_write(0x10); // read's address latched: DataReady(0xAB)
    ec.cmd(FAKE_WR_EC); // write starts mid-read: latched byte discarded
    ec.data_write(0x20);
    ec.data_write(0x55); // write lands correctly in mem[0x20]
    let read_result = ec.data_read(); // read's data read: nothing left
    if ec.mem[0x20] != 0x55 {
        return TestResult::Fail("write half of the interleave must still land");
    }
    if read_result == 0xAB {
        return TestResult::Fail("read half must NOT return its latched byte");
    }
    if ec.violations == 0 {
        return TestResult::Fail("interleave must register a protocol violation");
    }
    TestResult::Pass
}
kernel_test_in!("aml", smoke_ec_interleave_after_address_corrupts);

/// The shared gate itself: held → second acquisition fails;
/// dropped → acquisition succeeds again.
fn smoke_ec_shared_gate_try_acquire() -> TestResult {
    let g = match crate::oregion::try_acquire_ec_txn_gate() {
        Some(g) => g,
        None => return TestResult::Fail("gate must be free at test start"),
    };
    if crate::oregion::try_acquire_ec_txn_gate().is_some() {
        return TestResult::Fail("second try_acquire must fail while gate is held");
    }
    drop(g);
    if crate::oregion::try_acquire_ec_txn_gate().is_none() {
        return TestResult::Fail("gate must be free after guard drop");
    }
    TestResult::Pass
}
kernel_test_in!("aml", smoke_ec_shared_gate_try_acquire);

// ── SEC-F4 (#1291): unclamped PkgLength / element counts ────────────────────
//
// A lying PkgLength (up to ~256 MiB in the 4-byte form) used to flow
// unclamped into pkg_end, method body lengths, and Vec capacities.
// These tests pin the clamped behaviour: a malicious length is cut
// to the bytes actually present, and the honest case decodes exactly
// as before (the clamp is a no-op for honest lengths).
//
// PkgLength 0x10000 in 4-byte form: first byte 0xC0 (3 follow
// bytes), then 0x00, 0x10, 0x00 (len |= 0x10 << 12).

/// Lying MethodOp PkgLength must clamp the recorded body length to
/// the bytes actually present (pre-fix: body_len 65526, and
/// evaluate_method allocated vec![0u8; 65526] before failing).
/// Honest MethodOp with the same body shape must record the same
/// length — the clamp is a no-op for honest lengths.
fn smoke_aml_sec1291_method_pkglength_clamped() -> TestResult {
    crate::__reset_for_test();

    // Method(\LY1, 0) { Return(One) } with PkgLength claiming 0x10000.
    let lying: &[u8] = &[
        0x14, // MethodOp
        0xC0, 0x00, 0x10, 0x00, // PkgLength = 0x10000 (lying)
        b'\\', b'L', b'Y', b'1', b'_', // NameString \LY1_
        0x00, // MethodFlags: 0 args
        0xA4, 0x01, // ReturnOp OneOp
    ];
    if crate::__parse_body_for_test(lying, "\\").is_err() {
        return TestResult::Fail("lying method parse failed");
    }
    let m = match crate::find_node("\\LY1") {
        Some(m) => m,
        None => return TestResult::Fail("Method \\LY1 missing"),
    };
    if m.method_body != (11, 2) {
        return TestResult::Fail("lying method body length not clamped to remaining bytes");
    }
    match crate::eval::evaluate_method("\\LY1", &[]) {
        Ok(crate::Value::Integer(1)) => {}
        Ok(_) => return TestResult::Fail("lying method evaluated to wrong value"),
        Err(_) => return TestResult::Fail("lying method evaluation failed"),
    }

    // Honest twin: Method(\LY2, 0) { Return(One) }, PkgLength = 9.
    let honest: &[u8] = &[
        0x14, // MethodOp
        0x09, // PkgLength = 9 (honest: 1 + 5 + 1 + 2)
        b'\\', b'L', b'Y', b'2', b'_', // NameString \LY2_
        0x00, // MethodFlags: 0 args
        0xA4, 0x01, // ReturnOp OneOp
    ];
    if crate::__parse_body_for_test(honest, "\\").is_err() {
        return TestResult::Fail("honest method parse failed");
    }
    let m = match crate::find_node("\\LY2") {
        Some(m) => m,
        None => return TestResult::Fail("Method \\LY2 missing"),
    };
    if m.method_body.1 != 2 {
        return TestResult::Fail("honest method body length changed by clamp");
    }
    match crate::eval::evaluate_method("\\LY2", &[]) {
        Ok(crate::Value::Integer(1)) => TestResult::Pass,
        Ok(_) => TestResult::Fail("honest method evaluated to wrong value"),
        Err(_) => TestResult::Fail("honest method evaluation failed"),
    }
}
kernel_test_in!("aml", smoke_aml_sec1291_method_pkglength_clamped);

/// Lying ScopeOp PkgLength must not derail the namespace walk:
/// the scope and its child Name still register, and the walk
/// re-anchors at the buffer end.
fn smoke_aml_sec1291_scope_pkglength_clamped() -> TestResult {
    crate::__reset_for_test();

    // Scope(\X) { Name(_HID, DWord 0x12345678) }, PkgLength lying (0x10000).
    let body: &[u8] = &[
        0x10, // ScopeOp
        0xC0, 0x00, 0x10, 0x00, // PkgLength = 0x10000 (lying)
        b'\\', b'X', b'_', b'_', b'_', // NameString \X___
        0x08, // NameOp
        b'_', b'H', b'I', b'D', // NameString _HID
        0x0C, // DWordPrefix
        0x78, 0x56, 0x34, 0x12,
    ];
    let n = match crate::__parse_body_for_test(body, "\\") {
        Ok(n) => n,
        Err(_) => return TestResult::Fail("lying scope parse failed"),
    };
    if n != 2 {
        return TestResult::Fail("expected 2 nodes (Scope + Name)");
    }
    match crate::find_node("\\X._HID") {
        Some(node) => match node.value {
            Some(crate::NameValue::Integer(0x12345678)) => TestResult::Pass,
            _ => TestResult::Fail("_HID value didn't decode"),
        },
        None => TestResult::Fail("\\X._HID missing"),
    }
}
kernel_test_in!("aml", smoke_aml_sec1291_scope_pkglength_clamped);

/// Lying BankFieldOp PkgLength must not panic: pre-fix,
/// parse_bank_field_body sliced `&p.buf[pre..pkg_end]` with the
/// unclamped end (65538 into an 18-byte buffer) — an index panic.
/// Post-fix the clamp keeps the slice in bounds and the parse
/// completes.
fn smoke_aml_sec1291_bankfield_pkglength_clamped() -> TestResult {
    crate::__reset_for_test();

    // BankField(\RGN, \BNK, Zero, 0) { } with PkgLength lying (0x10000).
    let body: &[u8] = &[
        0x5B, 0x87, // BankFieldOp (extended)
        0xC0, 0x00, 0x10, 0x00, // PkgLength = 0x10000 (lying)
        b'\\', b'R', b'G', b'N', b'_', // RegionName \RGN_
        b'\\', b'B', b'N', b'K', b'_', // BankName \BNK_
        0x00, // BankValue: ZeroOp
        0x00, // FieldFlags
    ];
    let n = match crate::__parse_body_for_test(body, "\\") {
        Ok(n) => n,
        Err(_) => return TestResult::Fail("lying bankfield parse failed"),
    };
    if n != 1 {
        return TestResult::Fail("expected exactly 1 Field node");
    }
    TestResult::Pass
}
kernel_test_in!("aml", smoke_aml_sec1291_bankfield_pkglength_clamped);

/// Lying BufferOp PkgLength inside a method must yield the short
/// buffer actually present (pre-fix: Vec::with_capacity over the
/// lying data_len). Honest BufferOp with the same payload must
/// decode identically.
fn smoke_aml_sec1291_bufferop_pkglength_clamped() -> TestResult {
    // Method(\BF1, 0) { Return(Buffer(0x10000-lying) { 0xAA, 0xBB }) }.
    let lying_body: &[u8] = &[
        0xA4, // ReturnOp
        0x11, // BufferOp
        0xC0, 0x00, 0x10, 0x00, // PkgLength = 0x10000 (lying)
        0x0A, 0x02, // SizeTermArg = 2
        0xAA, 0xBB, // payload
    ];
    let blob = build_eval_method_blob(b"BF1_", 0, lying_body);
    if crate::__parse_body_for_test(&blob, "\\").is_err() {
        return TestResult::Fail("lying buffer method parse failed");
    }
    match crate::eval::evaluate_method("\\BF1", &[]) {
        Ok(crate::Value::Buffer(b)) if b == alloc::vec![0xAA, 0xBB] => {}
        Ok(_) => return TestResult::Fail("lying buffer decoded wrong"),
        Err(_) => return TestResult::Fail("lying buffer evaluation failed"),
    }

    // Honest twin: BufferOp PkgLength = 5 (1 + 2 + 2).
    let honest_body: &[u8] = &[
        0xA4, // ReturnOp
        0x11, // BufferOp
        0x05, // PkgLength = 5 (honest)
        0x0A, 0x02, // SizeTermArg = 2
        0xAA, 0xBB, // payload
    ];
    let blob = build_eval_method_blob(b"BF2_", 0, honest_body);
    if crate::__parse_body_for_test(&blob, "\\").is_err() {
        return TestResult::Fail("honest buffer method parse failed");
    }
    match crate::eval::evaluate_method("\\BF2", &[]) {
        Ok(crate::Value::Buffer(b)) if b == alloc::vec![0xAA, 0xBB] => TestResult::Pass,
        Ok(_) => TestResult::Fail("honest buffer decoded wrong"),
        Err(_) => TestResult::Fail("honest buffer evaluation failed"),
    }
}
kernel_test_in!("aml", smoke_aml_sec1291_bufferop_pkglength_clamped);

/// Lying VarPackageOp element count (a full u64 TermArg) must not
/// drive Vec::with_capacity(u64::MAX) — pre-fix that is a capacity
/// overflow panic. Post-fix the reservation is capped by the bytes
/// actually present (each element >= 1 byte) and the package holds
/// exactly the elements present. Honest VarPackage with the same
/// elements must decode identically.
fn smoke_aml_sec1291_varpackage_count_capped() -> TestResult {
    // Method(\VP1, 0) { Return(VarPackage(Qword MAX) { One, One }) }.
    let lying_body: &[u8] = &[
        0xA4, // ReturnOp
        0x13, // VarPackageOp
        0x0C, // PkgLength = 12 (1 + 9 + 2)
        0x0E, // QwordPrefix
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, // NumElements = u64::MAX
        0x01, 0x01, // One, One
    ];
    let blob = build_eval_method_blob(b"VP1_", 0, lying_body);
    if crate::__parse_body_for_test(&blob, "\\").is_err() {
        return TestResult::Fail("lying varpackage method parse failed");
    }
    // Linux keeps the declared count exactly (ACPICA dspkginit.c:
    // "the number of elements in the package will always be the
    // num_elements count ... padded out with objects of type
    // Uninitialized") and fails only when the count cannot be
    // allocated (AE_NO_MEMORY). A lying u64::MAX count narrows to
    // u32 0xFFFFFFFF, so the element array cannot be allocated;
    // NARF maps that to ExecutionLimit per the never-truncate
    // policy (eval.rs) instead of capping the count to the
    // elements present.
    match crate::eval::evaluate_method("\\VP1", &[]) {
        Err(crate::AmlError::ExecutionLimit) => {}
        Ok(_) => return TestResult::Fail("lying varpackage must fail closed (ExecutionLimit)"),
        Err(_) => return TestResult::Fail("lying varpackage failed with the wrong error"),
    }

    // In-budget lying count: the declared count is retained and
    // the missing elements are Uninitialized at the Object level,
    // as in ACPICA (eval.rs resizes with Object::Uninitialized).
    // The public boundary fails closed instead of coercing them
    // to zero: Object::snapshot() returns UninitializedElement
    // for a package holding uninitialized slots, so a method
    // returning the padded package errors here. That error pins
    // the padding: no padding would return Ok([1, 1]), and zero
    // padding would return Ok([1, 1, 0, 0]).
    let padded_body: &[u8] = &[
        0xA4, // ReturnOp
        0x13, // VarPackageOp
        0x05, // PkgLength = 5 (1 + 2 + 2)
        0x0A, 0x04, // NumElements = 4
        0x01, 0x01, // One, One
    ];
    let blob = build_eval_method_blob(b"VP3_", 0, padded_body);
    if crate::__parse_body_for_test(&blob, "\\").is_err() {
        return TestResult::Fail("padded varpackage method parse failed");
    }
    match crate::eval::evaluate_method("\\VP3", &[]) {
        Err(crate::AmlError::UninitializedElement) => {}
        Ok(_) => {
            return TestResult::Fail("padded varpackage must fail closed (UninitializedElement)");
        }
        Err(_) => return TestResult::Fail("padded varpackage failed with the wrong error"),
    }

    // Honest twin: NumElements = BytePrefix 2.
    let honest_body: &[u8] = &[
        0xA4, // ReturnOp
        0x13, // VarPackageOp
        0x05, // PkgLength = 5 (1 + 2 + 2)
        0x0A, 0x02, // NumElements = 2
        0x01, 0x01, // One, One
    ];
    let blob = build_eval_method_blob(b"VP2_", 0, honest_body);
    if crate::__parse_body_for_test(&blob, "\\").is_err() {
        return TestResult::Fail("honest varpackage method parse failed");
    }
    match crate::eval::evaluate_method("\\VP2", &[]) {
        Ok(crate::Value::Package(items)) => {
            if items.len() != 2 {
                return TestResult::Fail("honest varpackage held wrong element count");
            }
            if items.iter().any(|v| v.as_integer() != 1) {
                return TestResult::Fail("honest varpackage elements wrong");
            }
            TestResult::Pass
        }
        Ok(_) => TestResult::Fail("honest varpackage decoded wrong"),
        Err(_) => TestResult::Fail("honest varpackage evaluation failed"),
    }
}
kernel_test_in!("aml", smoke_aml_sec1291_varpackage_count_capped);

/// A Name holding a Buffer whose PkgLength lies records an
/// `Unparsed` length far beyond the AML store. Consumers must cap
/// the allocation to the store's actual remaining length and report
/// truncation (None / `Err(Truncated)`) instead of allocating the lying
/// length. Covers read_name_as_buffer (lib.rs), the eval_term_arg
/// Unparsed read and name_value_to_value (eval.rs). Honest twin
/// must decode to the real buffer.
fn smoke_aml_sec1291_unparsed_alloc_capped() -> TestResult {
    // Name(\Z9A, Buffer(0x10000-lying) { 0xAA, 0xBB }).
    let lying: &[u8] = &[
        0x08, // NameOp
        b'\\', b'Z', b'9', b'A', b'_', // NameString \Z9A_
        0x11, // BufferOp
        0xC0, 0x00, 0x10, 0x00, // PkgLength = 0x10000 (lying)
        0x0A, 0x02, // SizeTermArg = 2
        0xAA, 0xBB, // payload
    ];
    if crate::__parse_body_for_test(lying, "\\").is_err() {
        return TestResult::Fail("lying unparsed name parse failed");
    }
    if crate::read_name_as_buffer("\\Z9A").is_some() {
        return TestResult::Fail("lying unparsed buffer must report truncation (None)");
    }
    // Method(\Z9M, 0) { Return(\Z9A) } — eval_term_arg Unparsed path.
    let method_body: &[u8] = &[0xA4, b'\\', b'Z', b'9', b'A', b'_'];
    let blob = build_eval_method_blob(b"Z9M_", 0, method_body);
    if crate::__parse_body_for_test(&blob, "\\").is_err() {
        return TestResult::Fail("unparsed reader method parse failed");
    }
    match crate::eval::evaluate_method("\\Z9M", &[]) {
        Err(crate::AmlError::Truncated) => {}
        Ok(_) => return TestResult::Fail("lying unparsed read must fail closed (Truncated)"),
        Err(_) => return TestResult::Fail("lying unparsed read failed with the wrong error"),
    }
    // evaluate_object on the Name itself — name_value_to_value path.
    match crate::eval::evaluate_object("\\Z9A", &[]) {
        Err(crate::AmlError::Truncated) => {}
        Ok(_) => return TestResult::Fail("lying unparsed object must fail closed (Truncated)"),
        Err(_) => return TestResult::Fail("lying unparsed object failed with the wrong error"),
    }

    // Honest twin: Name(\Z9B, Buffer(5-honest) { 0xAA, 0xBB }).
    let honest: &[u8] = &[
        0x08, // NameOp
        b'\\', b'Z', b'9', b'B', b'_', // NameString \Z9B_
        0x11, // BufferOp
        0x05, // PkgLength = 5 (honest)
        0x0A, 0x02, // SizeTermArg = 2
        0xAA, 0xBB, // payload
    ];
    if crate::__parse_body_for_test(honest, "\\").is_err() {
        return TestResult::Fail("honest unparsed name parse failed");
    }
    match crate::read_name_as_buffer("\\Z9B") {
        Some(b) if b == alloc::vec![0xAA, 0xBB] => TestResult::Pass,
        Some(_) => TestResult::Fail("honest unparsed buffer decoded wrong"),
        None => TestResult::Fail("honest unparsed buffer must decode"),
    }
}
kernel_test_in!("aml", smoke_aml_sec1291_unparsed_alloc_capped);

// ── Silent-zero sweep ────────────────────────────────────────────────────
// Every site in the compat evaluator that used to fabricate
// `Integer(0)` for a failed evaluation must now fail closed. The
// slack-mode `evaluate_method` wrapper still folds a *void*
// method to `Integer(0)` (ACPICA interpreter slack — see
// `eval.rs`); the distinction lives in `Completion` and in
// `evaluate_method_value`.

/// An unknown opcode in TermArg position fails closed with
/// `UnsupportedOpcode` instead of fabricating `Integer(0)` —
/// both the unknown `0x5B`-extended opcode and a bare opcode
/// that is not a TermArg at all (`NameOp` 0x08 in value position).
fn smoke_aml_silent_zero_unknown_termarg_opcode_errors() -> TestResult {
    // Method(\SZX0, 0) { Return(0x5B 0xFF) } — unknown extended op.
    let blob = build_eval_method_blob(b"SZX0", 0, &[0xA4, 0x5B, 0xFF]);
    if crate::__parse_body_for_test(&blob, "\\").is_err() {
        return TestResult::Fail("unknown-ext-op method parse failed");
    }
    match crate::eval::evaluate_method("\\SZX0", &[]) {
        Err(crate::AmlError::UnsupportedOpcode) => {}
        Ok(_) => return TestResult::Fail("unknown extended opcode returned Ok (silent zero)"),
        Err(_) => return TestResult::Fail("unknown extended opcode failed with the wrong error"),
    }
    // Method(\SZX1, 0) { Return(NameOp ...) } — NameOp is a
    // NamedObj, never a TermArg.
    let blob = build_eval_method_blob(b"SZX1", 0, &[0xA4, 0x08, b'\\', b'X', b'X', b'X', b'X']);
    if crate::__parse_body_for_test(&blob, "\\").is_err() {
        return TestResult::Fail("bare-unknown-op method parse failed");
    }
    match crate::eval::evaluate_method("\\SZX1", &[]) {
        Err(crate::AmlError::UnsupportedOpcode) => TestResult::Pass,
        Ok(_) => TestResult::Fail("bare unknown opcode returned Ok (silent zero)"),
        Err(_) => TestResult::Fail("bare unknown opcode failed with the wrong error"),
    }
}
kernel_test_in!("aml", smoke_aml_silent_zero_unknown_termarg_opcode_errors);

/// A TermArg name that resolves to no node fails closed with
/// `NameNotFound` — the #2673 shape (`Return (RBUF)` missing and
/// silently reading as zero).
fn smoke_aml_silent_zero_missing_name_errors() -> TestResult {
    // Method(\SZM0, 0) { Return(\SZMN) } — \SZMN is never declared.
    let body: &[u8] = &[0xA4, b'\\', b'S', b'Z', b'M', b'N'];
    let blob = build_eval_method_blob(b"SZM0", 0, body);
    if crate::__parse_body_for_test(&blob, "\\").is_err() {
        return TestResult::Fail("missing-name method parse failed");
    }
    match crate::eval::evaluate_method("\\SZM0", &[]) {
        Err(crate::AmlError::NameNotFound) => TestResult::Pass,
        Ok(_) => TestResult::Fail("missing name returned Ok (silent zero)"),
        Err(_) => TestResult::Fail("missing name failed with the wrong error"),
    }
}
kernel_test_in!("aml", smoke_aml_silent_zero_missing_name_errors);

/// Void ≠ 0: a method that completes without `Return` is
/// `Completion::Void` (and `evaluate_method_value` fails closed
/// with `NoReturnValue`), while the slack-mode `evaluate_method`
/// wrapper still folds it to `Integer(0)` for void-method callers.
fn smoke_aml_silent_zero_void_is_not_zero() -> TestResult {
    // Method(\SZV0, 0) { Store(One, Local0) } — no Return.
    let body: &[u8] = &[0x70, 0x01, 0x60];
    let blob = build_eval_method_blob(b"SZV0", 0, body);
    if crate::__parse_body_for_test(&blob, "\\").is_err() {
        return TestResult::Fail("void method parse failed");
    }
    match crate::eval::evaluate_method("\\SZV0", &[]) {
        Ok(crate::Value::Integer(0)) => {}
        _ => return TestResult::Fail("slack evaluate_method must still fold void to Integer(0)"),
    }
    match crate::eval::evaluate_method_completion("\\SZV0", &[]) {
        Ok(crate::eval::Completion::Void) => {}
        _ => return TestResult::Fail("void method must complete as Completion::Void"),
    }
    match crate::eval::evaluate_method_value("\\SZV0", &[]) {
        Err(crate::AmlError::NoReturnValue) => TestResult::Pass,
        Ok(_) => TestResult::Fail("void method read as a value returned Ok (silent zero)"),
        Err(_) => TestResult::Fail("void method read as a value failed with the wrong error"),
    }
}
kernel_test_in!("aml", smoke_aml_silent_zero_void_is_not_zero);

/// Nested-call failures propagate instead of being swallowed into
/// `Integer(0)` — in value position (TermArg) and at statement
/// level alike. A void callee used as an operand fails closed
/// (`NoReturnValue`); a void callee called as a statement is
/// still success, because the statement discards the value.
///
/// Self-contained: the void helper is defined here, not borrowed
/// from `smoke_aml_silent_zero_void_is_not_zero`. The runner lays
/// tests out in ELF-section (link) order, not file order, and a
/// namespace-resetting test (`smoke_aml_sec1291_store_remaining_cap`)
/// runs between the two — so the `\SZV0` that test defines is gone
/// by the time this test runs, and the void-operand case read
/// `NameNotFound` instead of `NoReturnValue` (main run 46544991954).
fn smoke_aml_silent_zero_nested_call_failure_propagates() -> TestResult {
    // Void helper \SZV1 { Store(One, Local0) } — no Return.
    let blob = build_eval_method_blob(b"SZV1", 0, &[0x70, 0x01, 0x60]);
    if crate::__parse_body_for_test(&blob, "\\").is_err() {
        return TestResult::Fail("void helper parse failed");
    }
    // Helper \SZH0 { Return(0x5B 0xFF) } — always errors.
    let blob = build_eval_method_blob(b"SZH0", 0, &[0xA4, 0x5B, 0xFF]);
    if crate::__parse_body_for_test(&blob, "\\").is_err() {
        return TestResult::Fail("failing helper parse failed");
    }
    // Caller \SZH1 { Return(\SZH0) } — TermArg position.
    let blob = build_eval_method_blob(b"SZH1", 0, &[0xA4, b'\\', b'S', b'Z', b'H', b'0']);
    if crate::__parse_body_for_test(&blob, "\\").is_err() {
        return TestResult::Fail("termarg caller parse failed");
    }
    match crate::eval::evaluate_method("\\SZH1", &[]) {
        Err(crate::AmlError::UnsupportedOpcode) => {}
        Ok(_) => return TestResult::Fail("swallowed TermArg call failure returned Ok"),
        Err(_) => return TestResult::Fail("TermArg call failure propagated the wrong error"),
    }
    // Caller \SZH2 { \SZH0; Return(One) } — statement position.
    let blob = build_eval_method_blob(b"SZH2", 0, &[b'\\', b'S', b'Z', b'H', b'0', 0xA4, 0x01]);
    if crate::__parse_body_for_test(&blob, "\\").is_err() {
        return TestResult::Fail("statement caller parse failed");
    }
    match crate::eval::evaluate_method("\\SZH2", &[]) {
        Err(crate::AmlError::UnsupportedOpcode) => {}
        Ok(_) => return TestResult::Fail("swallowed statement call failure returned Ok"),
        Err(_) => return TestResult::Fail("statement call failure propagated the wrong error"),
    }
    // Caller \SZH3 { Return(\SZV1) } — void helper as an operand.
    let blob = build_eval_method_blob(b"SZH3", 0, &[0xA4, b'\\', b'S', b'Z', b'V', b'1']);
    if crate::__parse_body_for_test(&blob, "\\").is_err() {
        return TestResult::Fail("void-operand caller parse failed");
    }
    match crate::eval::evaluate_method("\\SZH3", &[]) {
        Err(crate::AmlError::NoReturnValue) => {}
        Ok(_) => return TestResult::Fail("void helper used as a value returned Ok"),
        Err(_) => return TestResult::Fail("void helper used as a value failed wrongly"),
    }
    // Caller \SZH4 { \SZV1; Return(7) } — void helper as a statement.
    let blob = build_eval_method_blob(
        b"SZH4",
        0,
        &[b'\\', b'S', b'Z', b'V', b'1', 0xA4, 0x0A, 0x07],
    );
    if crate::__parse_body_for_test(&blob, "\\").is_err() {
        return TestResult::Fail("void-statement caller parse failed");
    }
    match crate::eval::evaluate_method("\\SZH4", &[]) {
        Ok(crate::Value::Integer(7)) => TestResult::Pass,
        Ok(_) => TestResult::Fail("void helper as a statement returned the wrong value"),
        Err(_) => TestResult::Fail("void helper as a statement must succeed"),
    }
}
kernel_test_in!("aml", smoke_aml_silent_zero_nested_call_failure_propagates);

/// A failed OpRegion field read fails closed with `FieldAccess`
/// instead of fabricating `Integer(0)`. The field is registered
/// against a region that was never registered, mirroring the
/// strict evaluator's missing-region receipt.
fn smoke_aml_silent_zero_field_read_failure_errors() -> TestResult {
    // Unique names, no reset — the SEC-F1 / SEC-F4 convention in
    // this file. The field is registered against a region that was
    // never registered, mirroring the strict evaluator's
    // missing-region receipt.
    crate::push_field_node(crate::shared::SharedString::from("\\SZF0"));
    crate::oregion::register_field(crate::oregion::FieldInfo {
        path: narf_lib::tcb_arena::TcbString::copy_from_str("\\SZF0"),
        region_path: narf_lib::tcb_arena::TcbString::copy_from_str("\\SZF0.NONE"),
        bit_offset: 0,
        bit_length: 8,
        access_kind: 1,
        update_rule: 0,
        lock_rule: false,
        index_field: None,
        bank_field: None,
    });
    // Method(\SZFR, 0) { Return(\SZF0) }.
    let body: &[u8] = &[0xA4, b'\\', b'S', b'Z', b'F', b'0'];
    let blob = build_eval_method_blob(b"SZFR", 0, body);
    if crate::__parse_body_for_test(&blob, "\\").is_err() {
        return TestResult::Fail("field-reader method parse failed");
    }
    match crate::eval::evaluate_method("\\SZFR", &[]) {
        Err(crate::AmlError::FieldAccess) => TestResult::Pass,
        Ok(_) => TestResult::Fail("failed field read returned Ok (silent zero)"),
        Err(_) => TestResult::Fail("failed field read failed with the wrong error"),
    }
}
kernel_test_in!("aml", smoke_aml_silent_zero_field_read_failure_errors);

/// The cap helper itself: remaining length at an offset is the
/// store length minus the offset (saturating to 0 past the end).
fn smoke_aml_sec1291_store_remaining_cap() -> TestResult {
    crate::__reset_for_test();
    let body: &[u8] = &[
        0x08, // NameOp
        b'\\', b'Z', b'9', b'C', b'_', // NameString \Z9C_
        0x00, // ZeroOp
    ];
    if crate::__parse_body_for_test(body, "\\").is_err() {
        return TestResult::Fail("remaining-cap setup parse failed");
    }
    let total = crate::aml_total_len();
    if total != body.len() {
        return TestResult::Fail("store length must equal parsed body length");
    }
    if crate::aml_remaining_len(0) != total {
        return TestResult::Fail("remaining at 0 must equal total");
    }
    if crate::aml_remaining_len(total - 1) != 1 {
        return TestResult::Fail("remaining at total-1 must be 1");
    }
    if crate::aml_remaining_len(total) != 0 {
        return TestResult::Fail("remaining at total must be 0");
    }
    if crate::aml_remaining_len(total + 4096) != 0 {
        return TestResult::Fail("remaining past total must saturate to 0");
    }
    TestResult::Pass
}
kernel_test_in!("aml", smoke_aml_sec1291_store_remaining_cap);

// ── SEC-F2 (#1290): DSDT/SSDT checksum, mapped-window bound, store cap ───────
//
// Fixtures are built from the specification, not from the
// implementation: table layout + 8-bit checksum from ACPI 6.5 §5.2
// (36-byte header, length covers the whole table, all bytes sum to
// zero mod 256), PkgLength from §20.2.4. Tables live in real frames
// — a heap buffer's address is a kernel VA, not a phys, and the
// window check rightly rejects it.

/// Build a complete ACPI table: 36-byte header (ACPI 6.5 §5.2) +
/// body. The checksum byte (offset 9) is set so the 8-bit sum over
/// the whole table is zero when `good_checksum`; otherwise it is
/// off by one and the table must be rejected.
fn sdt_table(sig: &[u8; 4], revision: u8, body: &[u8], good_checksum: bool) -> alloc::vec::Vec<u8> {
    let mut t = alloc::vec::Vec::new();
    t.extend_from_slice(sig);
    let total = (36 + body.len()) as u32;
    t.extend_from_slice(&total.to_le_bytes());
    t.push(revision);
    t.push(0); // checksum placeholder
    t.extend_from_slice(b"NARFCO"); // OEM ID
    t.extend_from_slice(b"NARFTBL_"); // OEM table ID
    t.extend_from_slice(&0u32.to_le_bytes()); // OEM revision
    t.extend_from_slice(&0u32.to_le_bytes()); // creator ID
    t.extend_from_slice(&0u32.to_le_bytes()); // creator revision
    debug_assert_eq!(t.len(), 36);
    t.extend_from_slice(body);
    let sum: u8 = t.iter().fold(0u8, |a, b| a.wrapping_add(*b));
    let mut cksum = (0u8).wrapping_sub(sum);
    if !good_checksum {
        cksum = cksum.wrapping_add(1);
    }
    t[9] = cksum;
    t
}

/// Copy a synthetic table into a real frame; returns the frame plus
/// its physical address. The caller frees the frame on every path.
fn write_table_to_frame(
    bytes: &[u8],
) -> Result<(narf_memory::frame::PhysFrame, u64), &'static str> {
    if bytes.len() > 4096 {
        return Err("table does not fit in one frame");
    }
    let frame = match narf_memory::frame::alloc_frame() {
        Ok(f) => f,
        Err(_) => return Err("alloc_frame"),
    };
    let phys = frame.start_address().raw();
    let dst = frame.start_address().kernel_mut_ptr::<u8>();
    // SAFETY: the exclusively owned frame is mapped, the source fits in it,
    // and the source allocation does not overlap the destination frame.
    unsafe {
        core::ptr::copy_nonoverlapping(bytes.as_ptr(), dst, bytes.len());
    }
    Ok((frame, phys))
}

/// Synthetic DSDT/SSDT body: Scope(\T1) { Name(_HID, DWord 0x12345678) }.
/// Same shape as smoke_aml_synthetic_scope_and_name, distinct scope
/// name so it cannot collide with the boot DSDT.
fn dsdt_test_body() -> alloc::vec::Vec<u8> {
    let mut body: alloc::vec::Vec<u8> = alloc::vec::Vec::new();
    body.push(0x10); // ScopeOp
    let pkg_len_pos = body.len();
    body.push(0); // placeholder
    body.push(b'\\');
    body.extend_from_slice(b"T1__");
    body.push(0x08); // NameOp
    body.extend_from_slice(b"_HID");
    body.push(0x0C); // DWord prefix
    body.extend_from_slice(&0x12345678u32.to_le_bytes());
    // PkgLength covers from pkg_len_pos to end of body (NOT
    // including ScopeOp byte). Single-byte form, fits.
    let pkg_total = body.len() - pkg_len_pos;
    body[pkg_len_pos] = pkg_total as u8;
    body
}

/// Build a MethodOp blob of exactly `total_len` bytes (ACPI 6.5
/// §20.2.4 PkgLength). The method body is zeros; the parser skips
/// it via PkgLength, so the bytes are never decoded — only the
/// store grows. Used to fill the store to the cap.
fn method_blob_exact(total_len: usize) -> alloc::vec::Vec<u8> {
    // Layout: MethodOp(1) + PkgLength(n) + '\'(1) + "FILL"(4) +
    // flags(1) + body. PkgLength value = total_len - 1 (everything
    // after MethodOp). Byte count from the value's bit length:
    // 1 byte covers < 64, then 4 + 8*(n-1) bits.
    let pkg_val = total_len - 1;
    let n = if pkg_val < 64 {
        1
    } else if pkg_val < 4096 {
        2
    } else if pkg_val < (1 << 20) {
        3
    } else {
        4
    };
    let mut blob: alloc::vec::Vec<u8> = alloc::vec::Vec::new();
    blob.push(0x14); // MethodOp
    if n == 1 {
        blob.push((pkg_val & 0x3F) as u8);
    } else {
        blob.push(((pkg_val & 0x0F) as u8) | (((n - 1) as u8) << 6));
        for i in 0..n - 1 {
            blob.push(((pkg_val >> (4 + 8 * i)) & 0xFF) as u8);
        }
    }
    blob.push(b'\\');
    blob.extend_from_slice(b"FILL");
    blob.push(0x00); // MethodFlags: 0 args
    blob.resize(total_len, 0);
    blob
}

/// A valid DSDT and a valid SSDT both load via walk_aml_table:
/// nodes register, the AML store grows by exactly the body bytes.
fn smoke_aml_sec1290_dsdt_valid_loads() -> TestResult {
    crate::__reset_for_test();
    let body = dsdt_test_body();

    let table = sdt_table(b"DSDT", 2, &body, true);
    let (frame, phys) = match write_table_to_frame(&table) {
        Ok(v) => v,
        Err(m) => return TestResult::Fail(m),
    };
    // SAFETY: phys holds the complete table in our mapped frame, which
    // remains allocated until the walk returns.
    let n = match unsafe { crate::walk_aml_table(phys, "\\") } {
        Ok(n) => n,
        Err(_) => {
            narf_memory::frame::free_frame(frame);
            return TestResult::Fail("valid DSDT rejected");
        }
    };
    narf_memory::frame::free_frame(frame);
    if n != 2 {
        return TestResult::Fail("expected 2 nodes (Scope + Name) from DSDT");
    }
    if crate::aml_total_len() != body.len() {
        return TestResult::Fail("store did not grow by exactly the DSDT body");
    }
    match crate::find_node("\\T1._HID") {
        Some(node) => match node.value {
            Some(crate::NameValue::Integer(0x12345678)) => {}
            _ => return TestResult::Fail("_HID value didn't decode"),
        },
        None => return TestResult::Fail("\\T1._HID missing after DSDT walk"),
    }

    // Same body as an SSDT: same path, no integer-width side effect.
    let table = sdt_table(b"SSDT", 1, &body, true);
    let (frame, phys) = match write_table_to_frame(&table) {
        Ok(v) => v,
        Err(m) => return TestResult::Fail(m),
    };
    // SAFETY: phys holds the complete table in our mapped frame, which
    // remains allocated until the walk returns.
    let n = match unsafe { crate::walk_aml_table(phys, "\\") } {
        Ok(n) => n,
        Err(_) => {
            narf_memory::frame::free_frame(frame);
            return TestResult::Fail("valid SSDT rejected");
        }
    };
    narf_memory::frame::free_frame(frame);
    if n != 2 {
        return TestResult::Fail("expected 2 nodes (Scope + Name) from SSDT");
    }
    if crate::aml_total_len() != 2 * body.len() {
        return TestResult::Fail("store did not grow by exactly both bodies");
    }
    TestResult::Pass
}
kernel_test_in!("aml", smoke_aml_sec1290_dsdt_valid_loads);

/// A DSDT whose 8-bit checksum is off by one is rejected
/// fail-closed: BadTableChecksum, and the store does not grow.
fn smoke_aml_sec1290_dsdt_bad_checksum_rejected() -> TestResult {
    crate::__reset_for_test();
    let body = dsdt_test_body();
    let table = sdt_table(b"DSDT", 2, &body, false);
    let (frame, phys) = match write_table_to_frame(&table) {
        Ok(v) => v,
        Err(m) => return TestResult::Fail(m),
    };
    // SAFETY: the bad-checksum table is fully backed by our mapped frame,
    // which remains allocated until the walk returns.
    let r = unsafe { crate::walk_aml_table(phys, "\\") };
    narf_memory::frame::free_frame(frame);
    match r {
        Err(crate::AmlError::Acpi(narf_acpi::AcpiError::BadTableChecksum)) => {}
        Ok(_) => return TestResult::Fail("bad-checksum DSDT accepted"),
        Err(_) => return TestResult::Fail("bad-checksum DSDT failed with the wrong error"),
    }
    if crate::aml_total_len() != 0 || crate::node_count() != 0 {
        return TestResult::Fail("rejected table grew the store or registered nodes");
    }
    TestResult::Pass
}
kernel_test_in!("aml", smoke_aml_sec1290_dsdt_bad_checksum_rejected);

/// Table pointers outside the mapped window are rejected before any
/// byte is dereferenced: the window end itself, and a pointer whose
/// length addition overflows.
fn smoke_aml_sec1290_table_out_of_window_rejected() -> TestResult {
    crate::__reset_for_test();
    let window_end = narf_memory::mapped_window_end();
    if window_end == 0 {
        return TestResult::Fail("mapped_window_end is 0 (allocator not initialized?)");
    }
    for phys in [window_end, u64::MAX] {
        // SAFETY: both physical addresses fail the initial window check,
        // which returns before any pointer is dereferenced.
        match unsafe { crate::walk_aml_table(phys, "\\") } {
            Err(crate::AmlError::Acpi(narf_acpi::AcpiError::OutOfMappedWindow)) => {}
            Ok(_) => return TestResult::Fail("out-of-window table accepted"),
            Err(_) => return TestResult::Fail("out-of-window table failed with the wrong error"),
        }
    }
    if crate::aml_total_len() != 0 {
        return TestResult::Fail("rejected table grew the store");
    }
    TestResult::Pass
}
kernel_test_in!("aml", smoke_aml_sec1290_table_out_of_window_rejected);

/// The total store cap is enforced at the single append choke
/// point: fill the store to exactly one DSDT payload short of the
/// cap, then a further append and a valid DSDT walk both fail with
/// AmlStoreFull and the store does not grow.
fn smoke_aml_sec1290_store_cap_enforced() -> TestResult {
    crate::__reset_for_test();
    let payload = dsdt_test_body().len();
    let target = crate::MAX_AML_STORE_BYTES - payload + 1;
    while crate::aml_total_len() < target {
        let want = (target - crate::aml_total_len()).min(64 * 1024);
        if want < 8 {
            return TestResult::Fail("fill remainder too small for a Method blob");
        }
        let blob = method_blob_exact(want);
        if blob.len() != want {
            return TestResult::Fail("fill blob size mismatch");
        }
        if crate::__parse_body_for_test(&blob, "\\").is_err() {
            return TestResult::Fail("fill parse failed");
        }
    }
    if crate::aml_total_len() != target {
        return TestResult::Fail("fill did not reach exactly the target");
    }
    // One more body append past the cap must fail at the same choke point.
    let over = method_blob_exact(64);
    match crate::__parse_body_for_test(&over, "\\") {
        Err(crate::AmlError::AmlStoreFull) => {}
        _ => return TestResult::Fail("over-cap body append not rejected"),
    }
    // A valid DSDT that would exceed the cap is rejected, store untouched.
    let table = sdt_table(b"DSDT", 2, &dsdt_test_body(), true);
    let (frame, phys) = match write_table_to_frame(&table) {
        Ok(v) => v,
        Err(m) => return TestResult::Fail(m),
    };
    let before = crate::aml_total_len();
    // SAFETY: phys holds the complete table in our mapped frame, which
    // remains allocated until the walk returns.
    let r = unsafe { crate::walk_aml_table(phys, "\\") };
    narf_memory::frame::free_frame(frame);
    match r {
        Err(crate::AmlError::AmlStoreFull) => {}
        Ok(_) => return TestResult::Fail("over-cap DSDT accepted"),
        Err(_) => return TestResult::Fail("over-cap DSDT failed with the wrong error"),
    }
    if crate::aml_total_len() != before {
        return TestResult::Fail("rejected DSDT grew the store");
    }
    crate::__reset_for_test();
    TestResult::Pass
}
kernel_test_in!("aml", smoke_aml_sec1290_store_cap_enforced);
