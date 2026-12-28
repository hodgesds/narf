//! Synthetic forms of real AML battery methods, not copied firmware blobs.
//! These compile with kernel-test; hardware runs are a separate decision.
//!
//! Linux reference: b90c984d615e8ce2af96f5b1411a962d83fed2ad,
//! drivers/acpi/acpica/{dsobject.c,dspkginit.c,exoparg1.c,exresolv.c}, especially
//! acpi_ds_build_internal_{buffer,package}_obj and NULL package element reads.
//! Synthetic AML checks independently implement those semantics without hardware.
use crate::{AmlError, Value};
use alloc::vec::Vec;
use narf_kernel_test::{kernel_test_in, TestResult};

fn package(op: u8, body: &[u8]) -> Vec<u8> {
    let mut out = alloc::vec![op];
    let length = body.len() + if body.len() + 1 < 64 { 1 } else { 2 };
    if length < 64 {
        out.push(length as u8);
    } else {
        out.extend_from_slice(&[0x40 | (length & 15) as u8, (length >> 4) as u8]);
    }
    out.extend_from_slice(body);
    out
}
fn method(name: &[u8; 4], argc: u8, code: &[u8]) -> Vec<u8> {
    let mut body = name.to_vec();
    body.push(argc);
    body.extend_from_slice(code);
    package(0x14, &body)
}
fn buffer(bytes: &[u8]) -> Vec<u8> {
    let mut body = alloc::vec![0x0a, bytes.len() as u8];
    body.extend_from_slice(bytes);
    package(0x11, &body)
}
fn name(name: &[u8; 4], value: &[u8]) -> Vec<u8> {
    let mut out = alloc::vec![0x08];
    out.extend_from_slice(name);
    out.extend_from_slice(value);
    out
}
fn data_package(values: &[Vec<u8>]) -> Vec<u8> {
    let mut out = alloc::vec![values.len() as u8];
    for value in values {
        out.extend_from_slice(value);
    }
    package(0x12, &out)
}
fn parse(body: &[u8]) -> Result<(), &'static str> {
    crate::__parse_body_for_test(body, "\\")
        .map(|_| ())
        .map_err(|_| "fixture namespace parse")
}
fn result(value: Result<(), &'static str>) -> TestResult {
    match value {
        Ok(()) => TestResult::Pass,
        Err(error) => TestResult::Fail(error),
    }
}

fn battery_package_arguments_keep_identity() -> TestResult {
    // SAFETY: kernel smokes serialize namespace use.
    let _scope = unsafe { crate::__test_namespace_scope() };
    result((|| {
        let mut body = name(b"BX0I", &data_package(&alloc::vec![alloc::vec![0]; 20]));
        body.extend(name(
            b"BT0P",
            &data_package(&alloc::vec![alloc::vec![0]; 4]),
        ));
        // GBIX: SERN[Local2]=digit; Arg1[17]=SERN; BTYP=Integer32;
        // Arg1[18]=BTYP; Arg1[16]=Arg0 (the 128-bit EC string value).
        let mut code = name(b"SERN", &buffer(b"     \0"));
        code.extend_from_slice(&[0x70, 0x0a, 4, 0x62]);
        code.extend_from_slice(&[0x70, 0x0a, b'7', 0x88, b'S', b'E', b'R', b'N', 0x62, 0]);
        code.extend_from_slice(&[0x70, b'S', b'E', b'R', b'N', 0x88, 0x69, 0x0a, 17, 0]);
        code.extend(name(b"BTYP", &buffer(&[0; 5])));
        code.extend_from_slice(&[0x70, 0x0c, b'L', b'I', b'O', b'N', b'B', b'T', b'Y', b'P']);
        code.extend_from_slice(&[0x70, b'B', b'T', b'Y', b'P', 0x88, 0x69, 0x0a, 18, 0]);
        code.extend_from_slice(&[0x70, 0x68, 0x88, 0x69, 0x0a, 16, 0, 0xa4, 0x69]);
        body.extend(method(b"GBIX", 2, &code));
        let model = *b"MODEL1234567890\0";
        let mut caller = b"GBIX".to_vec();
        caller.extend(buffer(&model));
        caller.extend_from_slice(b"BX0I");
        caller.extend_from_slice(&[0xa4, b'B', b'X', b'0', b'I']);
        body.extend(method(b"_BIX", 0, &caller));
        // GBST: Arg3 indexes must update the caller's package, not a clone.
        let mut status = Vec::new();
        for index in 0..3 {
            status.extend_from_slice(&[0x70, 0x68 + index, 0x88, 0x6b, 0x0a, index, 0]);
        }
        status.extend_from_slice(&[0xa4, 0x6b]);
        body.extend(method(b"GBST", 4, &status));
        body.extend(method(
            b"_BST",
            0,
            &[
                b'G', b'B', b'S', b'T', 0x0a, 2, 0x0a, 50, 0x0a, 100, b'B', b'T', b'0', b'P', 0xa4,
                b'B', b'T', b'0', b'P',
            ],
        ));
        parse(&body)?;
        let Value::Package(info) =
            crate::eval::evaluate_method_value("\\_BIX", &[]).map_err(|_| "GBIX evaluation")?
        else {
            return Err("GBIX result type");
        };
        if info.len() != 20
            || info[16] != Value::Buffer(crate::shared::shared_bytes(&model))
            || info[17] != Value::Buffer(crate::shared::shared_bytes(b"    7\0"))
            || info[18] != Value::Buffer(crate::shared::shared_bytes(b"LION\0"))
        {
            return Err("GBIX lost package/string mutation or Buffer target conversion");
        }
        if crate::eval::evaluate_object("\\BX0I", &[]).ok() != Some(Value::Package(info)) {
            return Err("named package snapshot stale");
        }
        if crate::eval::evaluate_method_value("\\_BST", &[]).ok()
            != Some(Value::Package(crate::shared::shared_vec_of([
                Value::Integer(2),
                Value::Integer(50),
                Value::Integer(100),
                Value::Integer(0),
            ])))
        {
            return Err("GBST argument package was copied");
        }
        Ok(())
    })())
}
kernel_test_in!("aml/references", battery_package_arguments_keep_identity);

fn buffer_package_references_and_replacement() -> TestResult {
    // SAFETY: serialized scoped namespace fixture.
    let _scope = unsafe { crate::__test_namespace_scope() };
    result((|| {
        let mut body = name(b"BUFF", &buffer(&[1, 2, 3, 4]));
        body.extend(name(
            b"PACK",
            &data_package(&[data_package(&[buffer(&[5, 6])])]),
        ));
        // BPUT(Arg0): byte stores truncate to eight bits.
        body.extend(method(b"BPUT", 1, &[0x70, 0x0b, 0xff, 1, 0x88, 0x68, 1, 0]));
        let mut code = b"BPUTBUFF".to_vec();
        // RefOf(Name) -> Local -> DerefOf -> Index.
        code.extend_from_slice(&[
            0x70, 0x71, b'B', b'U', b'F', b'F', 0x60, 0x70, 0x0a, 9, 0x88, 0x83, 0x60, 0, 0,
        ]);
        // Index retains the Buffer object across a later named Store. Buffer
        // Store itself retains descriptor identity and existing length.
        code.extend_from_slice(&[0x88, b'B', b'U', b'F', b'F', 0, 0x61, 0x70]);
        code.extend(buffer(&[8]));
        code.extend_from_slice(b"BUFF");
        code.extend_from_slice(&[0x70, 0x0a, 7, 0x83, 0x61]);
        // Nested DerefOf(Index(DerefOf(Index(PACK,0)),0)) is the Buffer.
        let nested = [0x83, 0x88, 0x83, 0x88, b'P', b'A', b'C', b'K', 0, 0, 0, 0];
        code.extend_from_slice(b"BPUT");
        code.extend_from_slice(&nested);
        let mut ret = alloc::vec![0xa4];
        ret.extend(data_package(&[b"BUFF".to_vec(), nested.to_vec()]));
        code.extend(ret);
        body.extend(method(b"REFS", 0, &code));
        parse(&body)?;
        let expected = Value::Package(crate::shared::shared_vec_of([
            Value::Buffer(crate::shared::shared_bytes(&[7, 0, 0, 0])),
            Value::Buffer(crate::shared::shared_bytes(&[5, 0xff])),
        ]));
        if crate::eval::evaluate_method_value("\\REFS", &[]).ok() != Some(expected) {
            return Err("named Buffer/nested Package reference identity");
        }
        // Package replacement creates a new descriptor; an existing Index
        // reference continues to designate the prior Package's element.
        let mut old = name(b"POLD", &data_package(&[alloc::vec![1]]));
        let mut code = alloc::vec![0x88, b'P', b'O', b'L', b'D', 0, 0x60, 0x70];
        code.extend(data_package(&[alloc::vec![0x0a, 8]]));
        code.extend_from_slice(b"POLD");
        code.extend_from_slice(&[0x70, 0x0a, 9, 0x83, 0x60, 0xa4]);
        code.extend(data_package(&[b"POLD".to_vec(), alloc::vec![0x83, 0x60]]));
        old.extend(method(b"OLDI", 0, &code));
        parse(&old)?;
        let expected = Value::Package(crate::shared::shared_vec_of([
            Value::Package(crate::shared::shared_vec_of([Value::Integer(8)])),
            Value::Integer(9),
        ]));
        if crate::eval::evaluate_method_value("\\OLDI", &[]).ok() != Some(expected) {
            return Err("Index followed replacement Name instead of old package");
        }
        Ok(())
    })())
}
kernel_test_in!("aml/references", buffer_package_references_and_replacement);

fn local_store_copy_and_explicit_argument_reference() -> TestResult {
    // SAFETY: serialized scoped namespace fixture.
    let _scope = unsafe { crate::__test_namespace_scope() };
    result((|| {
        let mut body = method(b"ASET", 1, &[0x70, 0x0a, 42, 0x68]);
        body.extend(method(b"BPUT", 1, &[0x70, 0x0a, 9, 0x88, 0x68, 0, 0]));
        let mut code = alloc::vec![0x70, 1, 0x60];
        code.extend_from_slice(&[b'A', b'S', b'E', b'T', 0x71, 0x60]); // Arg0 contains RefOf(Local0).
        code.extend_from_slice(&[0x70]);
        code.extend(buffer(&[2, 3]));
        code.push(0x61);
        code.extend_from_slice(&[0x70, 0x61, 0x62]); // Store copies Local1 into Local2.
        code.extend_from_slice(&[b'B', b'P', b'U', b'T', 0x62, 0xa4]);
        code.extend(data_package(&[
            alloc::vec![0x60],
            alloc::vec![0x61],
            alloc::vec![0x62],
        ]));
        body.extend(method(b"LCOP", 0, &code));
        parse(&body)?;
        let expected = Value::Package(crate::shared::shared_vec_of([
            Value::Integer(42),
            Value::Buffer(crate::shared::shared_bytes(&[2, 3])),
            Value::Buffer(crate::shared::shared_bytes(&[9, 3])),
        ]));
        if crate::eval::evaluate_method_value("\\LCOP", &[]).ok() != Some(expected) {
            return Err("Local Store copy or explicit Arg reference semantics");
        }
        Ok(())
    })())
}
kernel_test_in!(
    "aml/references",
    local_store_copy_and_explicit_argument_reference
);

fn index_targets_consume_extent_and_fail_closed() -> TestResult {
    let mut state = super::EvalState::new(&[]);
    state.set_local(0, super::Value::buffer(crate::shared::shared_bytes(&[0])));
    for (bytes, error, extent) in [
        (
            alloc::vec![0x88, 0x60, 0x0a, 2, 0, 0xa3],
            AmlError::OperandValue,
            5,
        ),
        (alloc::vec![0x88, 1, 0, 0, 0xa3], AmlError::TypeMismatch, 4),
        (alloc::vec![0x88, 0x60, 0x0a], AmlError::Truncated, 3),
    ] {
        let mut cursor = 0;
        if super::write_target(&bytes, &mut cursor, super::Value::Integer(7), &mut state)
            != Err(error)
            || cursor != extent
        {
            return TestResult::Fail("Index target error lost cursor extent");
        }
    }
    if state.local(0).snapshot().ok() != Some(Value::Buffer(crate::shared::shared_bytes(&[0]))) {
        return TestResult::Fail("failed Index target modified data");
    }
    TestResult::Pass
}
kernel_test_in!(
    "aml/references",
    index_targets_consume_extent_and_fail_closed
);

fn index_references_stored_in_packages_remain_references() -> TestResult {
    // SAFETY: serialized namespace fixture.
    let _scope = unsafe { crate::__test_namespace_scope() };
    result((|| {
        let mut body = name(b"SRC0", &data_package(&[alloc::vec![1]]));
        body.extend(name(b"DST0", &data_package(&[alloc::vec![0]])));
        let mut code = alloc::vec![
            0x70, 0x88, b'S', b'R', b'C', b'0', 0, 0, 0x88, b'D', b'S', b'T', b'0', 0, 0
        ];
        code.extend_from_slice(&[
            0x70, 0x0a, 7, 0x88, b'S', b'R', b'C', b'0', 0, 0, 0xa4, 0x83, 0x88, b'D', b'S', b'T',
            b'0', 0, 0,
        ]);
        body.extend(method(b"RPKG", 0, &code));
        parse(&body)?;
        if crate::eval::evaluate_method_value("\\RPKG", &[]).ok() != Some(Value::Integer(7)) {
            return Err("Store eagerly dereferenced a Package Index reference");
        }
        let cycle = [
            0x70, 0x88, b'S', b'R', b'C', b'0', 0, 0, 0x88, b'S', b'R', b'C', b'0', 0, 0,
        ];
        parse(&method(b"CYCL", 0, &cycle))?;
        if crate::eval::evaluate_method_value("\\CYCL", &[]) != Err(AmlError::OperandValue) {
            return Err("strong package reference cycle accepted");
        }
        Ok(())
    })())
}
kernel_test_in!(
    "aml/references",
    index_references_stored_in_packages_remain_references
);

fn scoped_mutex_event_notify_operands() -> TestResult {
    // SAFETY: serialized namespace fixture.
    let _scope = unsafe { crate::__test_namespace_scope() };
    result((|| {
        let mut scope = b"DEVC".to_vec();
        scope.extend_from_slice(&[
            0x5b, 1, b'B', b'A', b'T', b'M', 0, 0x5b, 2, b'E', b'V', b'N', b'T',
        ]);
        let device = package(0x82, b"BAT0");
        scope.push(0x5b);
        scope.extend(device);
        let code = [
            0x70, 0x5b, 0x23, b'B', b'A', b'T', b'M', 0, 0, 0x60, 0x5b, 0x27, b'B', b'A', b'T',
            b'M', 0x5b, 0x23, b'B', b'A', b'T', b'M', 0, 0, 0x5b, 0x27, b'B', b'A', b'T', b'M',
            0x5b, 0x24, b'E', b'V', b'N', b'T', 0x5b, 0x25, b'E', b'V', b'N', b'T', 0, 0x5b, 0x26,
            b'E', b'V', b'N', b'T', 0x86, b'B', b'A', b'T', b'0', 1, 0xa4, 0x60,
        ];
        scope.extend(method(b"MUTX", 0, &code));
        scope.extend(method(b"MISS", 0, &[0x5b, 0x27, b'N', b'O', b'N', b'E']));
        parse(&package(0x10, &scope))?;
        let state = super::EvalState::with_scope(&[], "\\DEVC.MUTX");
        for (bytes, expected) in [
            (b"BATM", "\\DEVC.BATM"),
            (b"EVNT", "\\DEVC.EVNT"),
            (b"BAT0", "\\DEVC.BAT0"),
        ] {
            let mut cursor = 0;
            if super::parse_named_path(bytes, &mut cursor, &state).as_deref() != Ok(expected)
                || cursor != 4
            {
                return Err("SuperName lost lexical namespace scope");
            }
        }
        if crate::eval::evaluate_method_value("\\DEVC.MUTX", &[]) != Ok(Value::Integer(0)) {
            return Err("scoped SharedMutex/Event opcode evaluation");
        }
        if crate::eval::evaluate_method_value("\\DEVC.MISS", &[]) != Err(AmlError::NameNotFound) {
            return Err("missing synchronization name ignored");
        }
        Ok(())
    })())
}
kernel_test_in!("aml/references", scoped_mutex_event_notify_operands);

fn return_resolves_frame_slots_and_retains_index_descriptors() -> TestResult {
    // SAFETY: serialized namespace fixture.
    let _scope = unsafe { crate::__test_namespace_scope() };
    result((|| {
        let mut body = name(b"RBUF", &buffer(&[1, 2]));
        body.extend(method(
            b"RLOC",
            0,
            &[0x70, 0x0a, 42, 0x60, 0xa4, 0x71, 0x60],
        ));
        body.extend(method(b"RARG", 1, &[0xa4, 0x71, 0x68]));
        body.extend(method(
            b"RIDX",
            0,
            &[0xa4, 0x88, b'R', b'B', b'U', b'F', 1, 0],
        ));
        body.extend(method(
            b"RCAL",
            0,
            &[
                0x70, b'R', b'I', b'D', b'X', 0x60, 0x70, 0x0a, 9, 0x83, 0x60, 0xa4, b'R', b'B',
                b'U', b'F',
            ],
        ));
        parse(&body)?;
        if crate::eval::evaluate_method_value("\\RLOC", &[]) != Ok(Value::Integer(42))
            || crate::eval::evaluate_method_value("\\RARG", &[Value::Integer(17)])
                != Ok(Value::Integer(17))
        {
            return Err("Return retained a dead Local/Arg slot");
        }
        if crate::eval::evaluate_method_value("\\RCAL", &[])
            != Ok(Value::Buffer(crate::shared::shared_bytes(&[1, 9])))
        {
            return Err("Return eagerly dereferenced a live Index descriptor");
        }
        Ok(())
    })())
}
kernel_test_in!(
    "aml/references",
    return_resolves_frame_slots_and_retains_index_descriptors
);

// Exercise the same deferred Name -> shared Arg -> Index Store path as GBST,
// with genuinely uninitialized slots rather than explicit integer zeroes.
fn declared_package_extent_survives_namespace_and_argument_paths() -> TestResult {
    // SAFETY: serialized scoped namespace fixture; no regions or firmware IO.
    let _scope = unsafe { crate::__test_namespace_scope() };
    result((|| {
        let empty = package(0x12, &[4]);
        let mut body = name(b"BT0P", &empty);
        body.extend(name(b"COPY", &package(0x12, &[0])));
        body.extend(method(
            b"READ",
            0,
            &[0xa4, 0x83, 0x88, b'B', b'T', b'0', b'P', 0, 0],
        ));
        body.extend(method(
            b"TYPE",
            0,
            &[0xa4, 0x8e, 0x88, b'B', b'T', b'0', b'P', 0, 0],
        ));
        // Copy the partial package through Local and a named Package Store;
        // neither copy is allowed to convert missing slots into zeroes.
        let code = [
            0x70, b'B', b'T', b'0', b'P', 0x60, 0x70, 0x60, b'C', b'O', b'P', b'Y', 0xa4, 0x87,
            b'C', b'O', b'P', b'Y',
        ];
        body.extend(method(b"CPAR", 0, &code));
        let mut code = Vec::new();
        for index in 0..4u8 {
            code.extend_from_slice(&[0x70, 0x0a, 10 + index, 0x88, 0x68, 0x0a, index, 0]);
        }
        body.extend(method(b"FILL", 1, &code));
        let mut code = b"FILLBT0P".to_vec();
        code.extend_from_slice(&[0xa4, b'B', b'T', b'0', b'P']);
        body.extend(method(b"STAT", 0, &code));
        // Runtime Name and VarPackage use the same missing-slot semantics.
        let mut code = name(b"RPCK", &package(0x13, &[0x68]));
        code.extend_from_slice(b"FILLRPCK");
        code.extend_from_slice(&[0xa4, b'R', b'P', b'C', b'K']);
        body.extend(method(b"RUNT", 1, &code));
        parse(&body)?;
        if crate::eval::evaluate_method_value("\\READ", &[]) != Err(AmlError::UninitializedElement)
            || crate::eval::evaluate_method_value("\\TYPE", &[]) != Ok(Value::Integer(0))
            || crate::eval::evaluate_method_value("\\CPAR", &[]) != Ok(Value::Integer(4))
        {
            return Err("NULL package slot read/type/copy semantics");
        }
        let Some(node) = crate::find_node("\\COPY") else {
            return Err("partial package snapshot missing");
        };
        if node.value
            != Some(crate::NameValue::Package(crate::shared::shared_vec_of(
                core::iter::repeat_n(crate::NameValue::Uninitialized, 4),
            )))
        {
            return Err("partial package namespace snapshot fabricated initialized values");
        }
        let expected = Value::Package(crate::shared::shared_vec_of((10..14).map(Value::Integer)));
        if crate::eval::evaluate_method_value("\\STAT", &[]) != Ok(expected.clone())
            || crate::eval::evaluate_object("\\BT0P", &[]) != Ok(expected.clone())
            || crate::eval::evaluate_method_value("\\RUNT", &[Value::Integer(4)]) != Ok(expected)
        {
            return Err("declared package lost extent or argument Index stores");
        }
        Ok(())
    })())
}
kernel_test_in!(
    "aml/extents",
    declared_package_extent_survives_namespace_and_argument_paths
);

fn declared_buffer_extent_supports_named_fields_and_runtime_literals() -> TestResult {
    // SAFETY: serialized scoped namespace fixture; BufferFields are RAM only.
    let _scope = unsafe { crate::__test_namespace_scope() };
    result((|| {
        let empty = package(0x11, &[0x0a, 3]);
        let mut body = name(b"XX00", &empty);
        // CreateWordField(XX00,0,SSZE), CreateByteField(XX00,2,ACST).
        let fields = [
            0x8b, b'X', b'X', b'0', b'0', 0, b'S', b'S', b'Z', b'E', 0x8c, b'X', b'X', b'0', b'0',
            0x0a, 2, b'A', b'C', b'S', b'T', 0x70, 0x0b, 0x34, 0x12, b'S', b'S', b'Z', b'E', 0x70,
            0x0a, 7, b'A', b'C', b'S', b'T', 0xa4, b'X', b'X', b'0', b'0',
        ];
        body.extend(method(b"ACRD", 0, &fields));
        let mut code = name(b"RBUF", &empty);
        code.extend_from_slice(&[
            0x70, 0x0a, 9, 0x88, b'R', b'B', b'U', b'F', 0x0a, 2, 0, 0xa4, b'R', b'B', b'U', b'F',
        ]);
        body.extend(method(b"RBRT", 0, &code));
        parse(&body)?;
        if crate::eval::evaluate_object("\\XX00", &[])
            != Ok(Value::Buffer(crate::shared::shared_bytes(&[0; 3])))
            || crate::eval::evaluate_method_value("\\ACRD", &[])
                != Ok(Value::Buffer(crate::shared::shared_bytes(&[0x34, 0x12, 7])))
            || crate::eval::evaluate_method_value("\\RBRT", &[])
                != Ok(Value::Buffer(crate::shared::shared_bytes(&[0, 0, 9])))
        {
            return Err("declared Buffer length lost through Name/BufferField/runtime path");
        }
        // A longer initializer wins over the declared length, as in ACPICA.
        for (encoded, expected) in [
            (
                package(0x11, &[0x0a, 4, 1, 2]),
                crate::shared::shared_bytes(&[1, 2, 0, 0]),
            ),
            (
                package(0x11, &[0x0a, 1, 1, 2, 3]),
                crate::shared::shared_bytes(&[1, 2, 3]),
            ),
            (package(0x11, &[0]), crate::shared::shared_bytes(&[])),
        ] {
            if crate::eval::decode_value(&encoded) != Ok(Value::Buffer(expected)) {
                return Err("Buffer max(declared, initializer) extent");
            }
        }
        Ok(())
    })())
}
kernel_test_in!(
    "aml/extents",
    declared_buffer_extent_supports_named_fields_and_runtime_literals
);

fn declared_extents_are_bounded_and_do_not_consume_siblings() -> TestResult {
    // Per-object bounds are deliberate local policy, never silent truncation.
    let oversized = [0x0e, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff];
    for op in [0x11, 0x13] {
        if crate::eval::decode_value(&package(op, &oversized)) != Err(AmlError::ExecutionLimit) {
            return TestResult::Fail("declared allocation budget bypassed");
        }
    }
    // QwordConstant crosses the declared aggregate boundary but remaining
    // outer bytes would make it decodable if the inner bound were ignored.
    let malformed = [0x11, 2, 0x0e, 0, 0, 0, 0, 0, 0, 0, 0];
    if crate::eval::decode_value(&malformed) != Err(AmlError::Truncated)
        || crate::eval::decode_value(&[0x12, 9, 4]) != Err(AmlError::Truncated)
        || crate::eval::decode_value(&[0x12, 2, 1]) != Err(AmlError::UninitializedElement)
        || crate::eval::decode_value(&package(0x12, &[1, 0x0a, 7, 0x0a, 9]))
            != Ok(Value::Package(crate::shared::shared_vec_of([
                Value::Integer(7),
            ])))
    {
        return TestResult::Fail("malformed/partial/truncated aggregate handling");
    }
    // SAFETY: serialized scoped namespace fixture.
    let _scope = unsafe { crate::__test_namespace_scope() };
    let mut body = name(b"GOOD", &package(0x11, &[0x0a, 3]));
    body.extend(name(b"NEXT", &[1]));
    if parse(&body).is_err()
        || !matches!(
            crate::find_node("\\NEXT").and_then(|node| node.value),
            Some(crate::NameValue::Integer(1))
        )
    {
        return TestResult::Fail("deferred named aggregate consumed its sibling");
    }
    // A lying named aggregate extent fails the PkgLength check
    // (AE_AML_PACKAGE_LIMIT) but must not abort the table load:
    // ACPICA swallows the error at module level and keeps parsing
    // ("Ignoring error and continuing table load"), the node stays
    // published but valueless, and the following sibling parses.
    // (Linux v7.4-rc5: psargs.c ARGP_PKGLENGTH, psobject.c
    // AcpiPsCompleteOp, psloop.c module-level swallow.)
    let mut body = name(b"BAD0", &[0x11, 63, 0x0a, 3]);
    body.extend(name(b"AFTR", &[1]));
    if crate::__parse_body_for_test(&body, "\\").is_err() {
        return TestResult::Fail("lying named aggregate aborted the parse");
    }
    if !matches!(
        crate::find_node("\\BAD0").and_then(|node| node.value),
        Some(crate::NameValue::Unparsed { .. })
    ) {
        return TestResult::Fail("lying named aggregate must stay published as Unparsed");
    }
    if crate::read_name_as_buffer("\\BAD0").is_some() {
        return TestResult::Fail("lying named aggregate must fail closed on read");
    }
    if !matches!(
        crate::find_node("\\AFTR").and_then(|node| node.value),
        Some(crate::NameValue::Integer(1))
    ) {
        return TestResult::Fail("sibling after a lying named aggregate must still parse");
    }
    TestResult::Pass
}
kernel_test_in!(
    "aml/extents",
    declared_extents_are_bounded_and_do_not_consume_siblings
);

// ── Buffer fields over Args, Locals and other unnamed Buffers ──────────────
//
// dsopcode.c::acpi_ds_init_buffer_field binds a CreateXxxField / CreateField
// to the Buffer object its source resolves to; exfield.c reads and writes go
// through that object; dsmethod.c::acpi_ds_terminate_control_method deletes
// the field node when the method returns.

const CDW1: &[u8; 4] = b"CDW1";
const CDW2: &[u8; 4] = b"CDW2";
const CDW3: &[u8; 4] = b"CDW3";

fn dwords(values: [u32; 3]) -> crate::shared::SharedVec<u8> {
    crate::shared::shared_vec_of(values.iter().flat_map(|v| v.to_le_bytes()))
}

fn osc_writes_through_arg3_and_returns_it() -> TestResult {
    // SAFETY: serialized scoped namespace fixture; BufferFields are RAM only.
    let _scope = unsafe { crate::__test_namespace_scope() };
    result((|| {
        // Method(_OSC, 4) {
        //   CreateDWordField(Arg3, Zero, CDW1)
        //   CreateDWordField(Arg3, 4, CDW2)
        //   CreateDWordField(Arg3, 8, CDW3)
        //   And(CDW3, 0x1D, CDW3)   // mask unsupported control bits
        //   Or(CDW1, 0x10, CDW1)    // capabilities masked
        //   Return(Arg3)
        // }
        let mut code = Vec::new();
        for (index, field) in [(0u8, CDW1), (4, CDW2), (8, CDW3)] {
            code.extend_from_slice(&[0x8a, 0x6b, 0x0a, index]);
            code.extend_from_slice(field);
        }
        code.push(0x7b);
        code.extend_from_slice(CDW3);
        code.extend_from_slice(&[0x0a, 0x1d]);
        code.extend_from_slice(CDW3);
        code.push(0x7d);
        code.extend_from_slice(CDW1);
        code.extend_from_slice(&[0x0a, 0x10]);
        code.extend_from_slice(CDW1);
        code.extend_from_slice(&[0xa4, 0x6b]);
        let mut body = method(b"_OSC", 4, &code);
        // Method(CALR) {
        //   Store(Buffer(12){0, 0x1F, 0xFF}, Local0)
        //   _OSC(Buffer(16){}, One, 3, Local0)
        //   Return(Local0)          // the callee's writes, by reference
        // }
        let mut code = alloc::vec![0x70];
        code.extend(buffer(&dwords([0, 0x1f, 0xff])));
        code.push(0x60);
        code.extend_from_slice(b"_OSC");
        code.extend(buffer(&[0; 16]));
        code.extend_from_slice(&[0x01, 0x0a, 3, 0x60, 0xa4, 0x60]);
        body.extend(method(b"CALR", 0, &code));
        parse(&body)?;

        let expected = Value::Buffer(dwords([0x10, 0x1f, 0x1d]));
        let args = [
            Value::Buffer(crate::shared::shared_bytes(&[0; 16])),
            Value::Integer(1),
            Value::Integer(3),
            Value::Buffer(dwords([0, 0x1f, 0xff])),
        ];
        if crate::eval::evaluate_method_value("\\_OSC", &args) != Ok(expected.clone()) {
            return Err("_OSC field stores not visible through Return(Arg3)");
        }
        if crate::eval::evaluate_method_value("\\CALR", &[]) != Ok(expected) {
            return Err("callee field stores not visible in the caller's Local");
        }
        for field in [CDW1, CDW2, CDW3] {
            let mut path = alloc::string::String::from("\\_OSC.");
            path.push_str(core::str::from_utf8(field).map_err(|_| "field name")?);
            if crate::find_node(&path).is_some() {
                return Err("_OSC temporary field outlived the method");
            }
        }
        Ok(())
    })())
}
kernel_test_in!("aml/buffer-fields", osc_writes_through_arg3_and_returns_it);

fn local_and_call_result_fields_bind_their_buffer() -> TestResult {
    // SAFETY: serialized scoped namespace fixture; BufferFields are RAM only.
    let _scope = unsafe { crate::__test_namespace_scope() };
    result((|| {
        // Method(LOCF) {
        //   Store(Buffer(4){0x11, 0x22, 0x33, 0x44}, Local0)
        //   CreateWordField(Local0, One, LWRD)
        //   Store(0xBEEF, LWRD)
        //   Return(Local0)
        // }
        let mut code = alloc::vec![0x70];
        code.extend(buffer(&[0x11, 0x22, 0x33, 0x44]));
        code.extend_from_slice(&[0x60, 0x8b, 0x60, 0x01]);
        code.extend_from_slice(b"LWRD");
        code.extend_from_slice(&[0x70, 0x0b, 0xef, 0xbe]);
        code.extend_from_slice(b"LWRD");
        code.extend_from_slice(&[0xa4, 0x60]);
        let mut body = method(b"LOCF", 0, &code);
        // Method(GETB) { Return(Buffer(4){1, 2, 3, 4}) }
        // Method(MCSR) { CreateDWordField(GETB(), Zero, MFLD)  Return(MFLD) }
        let mut code = alloc::vec![0xa4];
        code.extend(buffer(&[1, 2, 3, 4]));
        body.extend(method(b"GETB", 0, &code));
        let mut code = alloc::vec![0x8a];
        code.extend_from_slice(b"GETB");
        code.push(0x00);
        code.extend_from_slice(b"MFLD");
        code.push(0xa4);
        code.extend_from_slice(b"MFLD");
        body.extend(method(b"MCSR", 0, &code));
        // Name(WOUT, Buffer(9){})  Name(NOUT, Zero)
        // Method(CFLD, 1) {
        //   CreateField(Arg0, 4, 8, NIBS)    // straddles bytes 0 and 1
        //   CreateField(Arg0, 0, 72, WIDE)   // wider than an Integer
        //   Store(0xAB, NIBS)
        //   Store(WIDE, WOUT)
        //   Store(NIBS, NOUT)
        //   Return(Arg0)
        // }
        body.extend(name(b"WOUT", &package(0x11, &[0x0a, 9])));
        body.extend(name(b"NOUT", &[0x00]));
        let mut code = alloc::vec![0x5b, 0x13, 0x68, 0x0a, 4, 0x0a, 8];
        code.extend_from_slice(b"NIBS");
        code.extend_from_slice(&[0x5b, 0x13, 0x68, 0x00, 0x0a, 72]);
        code.extend_from_slice(b"WIDE");
        code.extend_from_slice(&[0x70, 0x0a, 0xab]);
        code.extend_from_slice(b"NIBS");
        code.extend_from_slice(b"\x70WIDEWOUT\x70NIBSNOUT\xa4\x68");
        body.extend(method(b"CFLD", 1, &code));
        parse(&body)?;

        if crate::eval::evaluate_method_value("\\LOCF", &[])
            != Ok(Value::Buffer(crate::shared::shared_bytes(&[
                0x11, 0xef, 0xbe, 0x44,
            ])))
        {
            return Err("Local buffer field store not visible through the Local");
        }
        if crate::eval::evaluate_method_value("\\MCSR", &[]) != Ok(Value::Integer(0x0403_0201)) {
            return Err("field over a method call result");
        }
        let mut wide = crate::shared::shared_bytes(&[0x0f, 0xf0, 0, 0, 0, 0, 0, 0, 0x5a, 0xff]);
        let result = crate::eval::evaluate_method_value("\\CFLD", &[Value::Buffer(wide.clone())]);
        wide[0] = 0xbf;
        wide[1] = 0xfa;
        if result != Ok(Value::Buffer(wide.clone())) {
            return Err("CreateField bit splice not visible through Arg0");
        }
        if crate::read_name_as_buffer("\\WOUT").as_deref() != Some(&wide[..9])
            || crate::eval::evaluate_object("\\NOUT", &[]) != Ok(Value::Integer(0xab))
        {
            return Err("CreateField wide Buffer read or field read-back");
        }
        if ["\\LOCF.LWRD", "\\MCSR.MFLD", "\\CFLD.NIBS", "\\CFLD.WIDE"]
            .iter()
            .any(|path| crate::find_node(path).is_some())
        {
            return Err("temporary field outlived the method");
        }
        Ok(())
    })())
}
kernel_test_in!(
    "aml/buffer-fields",
    local_and_call_result_fields_bind_their_buffer
);

fn arg_field_reads_later_buffer_stores() -> TestResult {
    // SAFETY: serialized scoped namespace fixture; BufferFields are RAM only.
    let _scope = unsafe { crate::__test_namespace_scope() };
    result((|| {
        // Name(SBUF, Buffer(4){})  Name(SOUT, Zero)
        // Method(SRD1, 1) {
        //   CreateDWordField(Arg0, Zero, SFLD)
        //   Store(Buffer(4){0x78, 0x56, 0x34, 0x12}, SBUF)  // copies in place
        //   Store(SFLD, SOUT)
        //   Store(0x9A, Index(Arg0, 3))
        //   Return(SFLD)
        // }
        // Method(SRDC) { Return(SRD1(SBUF)) }
        let mut body = name(b"SBUF", &buffer(&[0; 4]));
        body.extend(name(b"SOUT", &[0x00]));
        let mut code = alloc::vec![0x8a, 0x68, 0x00];
        code.extend_from_slice(b"SFLD");
        code.push(0x70);
        code.extend(buffer(&[0x78, 0x56, 0x34, 0x12]));
        code.extend_from_slice(b"SBUF\x70SFLDSOUT");
        code.extend_from_slice(&[0x70, 0x0a, 0x9a, 0x88, 0x68, 0x0a, 3, 0x00]);
        code.extend_from_slice(b"\xa4SFLD");
        body.extend(method(b"SRD1", 1, &code));
        body.extend(method(b"SRDC", 0, b"\xa4SRD1SBUF"));
        parse(&body)?;
        if crate::eval::evaluate_method_value("\\SRDC", &[]) != Ok(Value::Integer(0x9a34_5678))
            || crate::eval::evaluate_object("\\SOUT", &[]) != Ok(Value::Integer(0x1234_5678))
        {
            return Err("Arg field did not read later stores to its buffer");
        }
        if crate::read_name_as_buffer("\\SBUF")
            != Some(crate::shared::shared_bytes(&[0x78, 0x56, 0x34, 0x9a]))
        {
            return Err("named Buffer passed as Arg0 lost the callee's store");
        }
        if crate::find_node("\\SRD1.SFLD").is_some() {
            return Err("temporary field outlived the method");
        }
        Ok(())
    })())
}
kernel_test_in!("aml/buffer-fields", arg_field_reads_later_buffer_stores);

fn arg_field_past_buffer_end_is_an_error() -> TestResult {
    // SAFETY: serialized scoped namespace fixture; BufferFields are RAM only.
    let _scope = unsafe { crate::__test_namespace_scope() };
    result((|| {
        // Method(FITS, 1) { CreateDWordField(Arg0, Zero, FFLD)  Return(FFLD) }
        // Method(OOR1, 1) { CreateDWordField(Arg0, One, OFLD)  Return(One) }
        // Method(OOR2, 1) { CreateField(Arg0, 30, 3, OFLD)  Return(One) }
        // Method(ZLEN, 1) { CreateField(Arg0, Zero, Zero, OFLD)  Return(One) }
        // Method(PART, 1) {
        //   CreateByteField(Arg0, Zero, PFLD)    // fits, then the method fails
        //   CreateQWordField(Arg0, Zero, OFLD)
        // }
        let mut code = alloc::vec![0x8a, 0x68, 0x00];
        code.extend_from_slice(b"FFLD");
        code.push(0xa4);
        code.extend_from_slice(b"FFLD");
        let mut body = method(b"FITS", 1, &code);
        for (method_name, create) in [
            (b"OOR1", &[0x8a, 0x68, 0x01][..]),
            (b"OOR2", &[0x5b, 0x13, 0x68, 0x0a, 30, 0x0a, 3][..]),
            (b"ZLEN", &[0x5b, 0x13, 0x68, 0x00, 0x00][..]),
        ] {
            let mut code = create.to_vec();
            code.extend_from_slice(b"OFLD");
            code.extend_from_slice(&[0xa4, 0x01]);
            body.extend(method(method_name, 1, &code));
        }
        let mut code = alloc::vec![0x8c, 0x68, 0x00];
        code.extend_from_slice(b"PFLD");
        code.extend_from_slice(&[0x8f, 0x68, 0x00]);
        code.extend_from_slice(b"OFLD");
        body.extend(method(b"PART", 1, &code));
        parse(&body)?;

        let four = [Value::Buffer(crate::shared::shared_bytes(&[1, 2, 3, 4]))];
        if crate::eval::evaluate_method_value("\\FITS", &four) != Ok(Value::Integer(0x0403_0201)) {
            return Err("a field that exactly fits the buffer");
        }
        for path in ["\\OOR1", "\\OOR2", "\\ZLEN", "\\PART"] {
            if crate::eval::evaluate_method_value(path, &four) != Err(AmlError::OperandValue) {
                return Err("field past the buffer end (AE_AML_BUFFER_LIMIT) or zero length");
            }
        }
        if [
            "\\OOR1.OFLD",
            "\\OOR2.OFLD",
            "\\ZLEN.OFLD",
            "\\PART.OFLD",
            "\\PART.PFLD",
        ]
        .iter()
        .any(|path| crate::find_node(path).is_some())
        {
            return Err("failed method left a field node behind");
        }
        // A non-Buffer source that cannot convert is AE_AML_OPERAND_TYPE.
        let package = [Value::Package(crate::shared::shared_vec_of(
            core::iter::repeat_n(Value::Integer(0), 4),
        ))];
        if crate::eval::evaluate_method_value("\\FITS", &package) != Err(AmlError::TypeMismatch) {
            return Err("Package source accepted as a buffer");
        }
        // An Integer converts to an 8-byte buffer (ARGI_BUFFER).
        if crate::eval::evaluate_method_value("\\FITS", &[Value::Integer(0x1_2345_6789)])
            != Ok(Value::Integer(0x2345_6789))
        {
            return Err("Integer source not converted to a Buffer");
        }
        Ok(())
    })())
}
kernel_test_in!("aml/buffer-fields", arg_field_past_buffer_end_is_an_error);

fn recursive_field_creation_does_not_rebind_the_outer_frame() -> TestResult {
    // SAFETY: serialized scoped namespace fixture; BufferFields are RAM only.
    let _scope = unsafe { crate::__test_namespace_scope() };
    result((|| {
        // Method(RECU, 2) {
        //   CreateByteField(Arg0, Zero, RFLD)
        //   If (Arg1) { Return(RECU(Buffer(1){0x22}, Zero)) }
        //   Return(RFLD)
        // }
        let mut code = alloc::vec![0x8c, 0x68, 0x00];
        code.extend_from_slice(b"RFLD");
        let mut then = alloc::vec![0x69, 0xa4];
        then.extend_from_slice(b"RECU");
        then.extend(buffer(&[0x22]));
        then.push(0x00);
        code.extend(package(0xa0, &then));
        code.push(0xa4);
        code.extend_from_slice(b"RFLD");
        parse(&method(b"RECU", 2, &code))?;
        let arg = Value::Buffer(crate::shared::shared_bytes(&[0x11]));
        if crate::eval::evaluate_method_value("\\RECU", &[arg.clone(), Value::Integer(0)])
            != Ok(Value::Integer(0x11))
        {
            return Err("single frame field read");
        }
        // ACPICA: AE_ALREADY_EXISTS for the inner frame's RFLD.
        if crate::eval::evaluate_method_value("\\RECU", &[arg, Value::Integer(1)])
            != Err(AmlError::TypeMismatch)
        {
            return Err("inner frame rebound the outer frame's live field");
        }
        if crate::find_node("\\RECU.RFLD").is_some() {
            return Err("outer frame's field survived the failed method");
        }
        Ok(())
    })())
}
kernel_test_in!(
    "aml/buffer-fields",
    recursive_field_creation_does_not_rebind_the_outer_frame
);
