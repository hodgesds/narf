//! Fixture tests for the CRIU image parser (#4054 slice 0).
//!
//! Fixtures are synthetic byte strings built to the upstream format
//! (magic.h + images/*.proto @ criu b4ebcc721708): magics and field
//! numbers are the real ones, payloads are hand-encoded protobuf. They
//! are NOT images captured from a real Linux `criu dump` — that
//! fixture set is a follow-on validation; the resume acceptance
//! fixture is generated in code (`synthetic` + production tests).

use narf_criu_image::*;

fn varint(mut v: u64, out: &mut Vec<u8>) {
    loop {
        let byte = (v & 0x7f) as u8;
        v >>= 7;
        if v == 0 {
            out.push(byte);
            return;
        }
        out.push(byte | 0x80);
    }
}

fn field_varint(field: u32, v: u64, out: &mut Vec<u8>) {
    varint(u64::from(field) << 3, out);
    varint(v, out);
}

fn field_bytes(field: u32, payload: &[u8], out: &mut Vec<u8>) {
    varint((u64::from(field) << 3) | 2, out);
    varint(payload.len() as u64, out);
    out.extend_from_slice(payload);
}

fn field_str(field: u32, s: &str, out: &mut Vec<u8>) {
    field_bytes(field, s.as_bytes(), out);
}

/// Frame entries as an image file of `kind` (common-magic head except
/// inventory, u32 size-prefixed entries).
fn image(kind: ImageKind, entries: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    if kind != ImageKind::Inventory {
        out.extend_from_slice(&IMG_COMMON_MAGIC.to_le_bytes());
    }
    out.extend_from_slice(&kind.magic().to_le_bytes());
    for entry in entries {
        out.extend_from_slice(&(entry.len() as u32).to_le_bytes());
        out.extend_from_slice(entry);
    }
    out
}

fn inventory_entry(img_version: u32) -> Vec<u8> {
    let mut e = Vec::new();
    field_varint(1, u64::from(img_version), &mut e);
    field_varint(2, 1, &mut e); // fdinfo_per_id
    e
}

#[test]
fn inventory_v1_1_parses() {
    let bytes = image(ImageKind::Inventory, &[inventory_entry(2)]);
    let inv = parse_inventory(&bytes).expect("v1.1 inventory");
    assert_eq!(inv.img_version, IMG_VERSION_V1_1);
    assert!(inv.fdinfo_per_id);
}

#[test]
fn inventory_other_versions_refuse_by_name() {
    for version in [1u32, 3, 99] {
        let bytes = image(ImageKind::Inventory, &[inventory_entry(version)]);
        assert_eq!(
            parse_inventory(&bytes),
            Err(Refusal::UnsupportedImgVersion { got: version }),
            "img_version {version}"
        );
    }
}

#[test]
fn inventory_compressed_pages_and_plugins_refuse() {
    let mut e = inventory_entry(2);
    field_varint(15, 1, &mut e); // compress = COMPRESS_BLOCK
    let bytes = image(ImageKind::Inventory, &[e]);
    assert_eq!(
        parse_inventory(&bytes),
        Err(Refusal::CompressedPages { mode: 1 })
    );

    let mut plugins = Vec::new();
    field_str(12, "cuda_plugin", &mut plugins);
    let mut e = inventory_entry(2);
    field_bytes(12, &plugins, &mut e);
    let bytes = image(ImageKind::Inventory, &[e]);
    match parse_inventory(&bytes) {
        Err(Refusal::PluginsPresent { plugins }) => {
            assert_eq!(plugins, vec!["cuda_plugin".to_string()]);
        }
        other => panic!("expected PluginsPresent, got {other:?}"),
    }
}

#[test]
fn unknown_field_refuses() {
    let mut e = inventory_entry(2);
    field_varint(42, 1, &mut e);
    let bytes = image(ImageKind::Inventory, &[e]);
    assert_eq!(
        parse_inventory(&bytes),
        Err(Refusal::UnknownField {
            message: "inventory_entry",
            field: 42
        })
    );
}

#[test]
fn pstree_parses_packed_and_unpacked_threads() {
    let mut a = Vec::new();
    field_varint(1, 100, &mut a); // pid
    field_varint(2, 1, &mut a); // ppid
    field_varint(3, 100, &mut a); // pgid
    field_varint(4, 100, &mut a); // sid
    field_varint(5, 100, &mut a); // threads, unpacked
    field_varint(5, 101, &mut a);
    let mut b = Vec::new();
    field_varint(1, 200, &mut b);
    field_varint(2, 100, &mut b);
    field_varint(3, 100, &mut b);
    field_varint(4, 100, &mut b);
    let mut packed = Vec::new();
    varint(200, &mut packed);
    varint(201, &mut packed);
    field_bytes(5, &packed, &mut b); // threads, packed
    let bytes = image(ImageKind::Pstree, &[a, b]);
    let tree = parse_pstree(&bytes).expect("pstree");
    assert_eq!(tree.len(), 2);
    assert_eq!(tree[0].pid, 100);
    assert_eq!(tree[0].threads, vec![100, 101]);
    assert_eq!(tree[1].ppid, 100);
    assert_eq!(tree[1].threads, vec![200, 201]);
}

#[test]
fn framing_refuses_bad_magic_truncation_and_oversize() {
    assert_eq!(
        parse_image(&[0xde, 0xad, 0xbe, 0xef]),
        Err(Refusal::BadHeadMagic { got: 0xefbe_adde })
    );
    // Common magic + magic outside the subset.
    let mut bytes = IMG_COMMON_MAGIC.to_le_bytes().to_vec();
    bytes.extend_from_slice(&0x1111_1111u32.to_le_bytes());
    assert_eq!(
        parse_image(&bytes),
        Err(Refusal::UnknownMagic { got: 0x1111_1111 })
    );
    // Inventory magic behind a common head is not a real image.
    let mut bytes = IMG_COMMON_MAGIC.to_le_bytes().to_vec();
    bytes.extend_from_slice(&ImageKind::Inventory.magic().to_le_bytes());
    assert!(matches!(
        parse_image(&bytes),
        Err(Refusal::UnknownMagic { .. })
    ));
    // Entry size past end of file.
    let mut bytes = image(ImageKind::Pstree, &[]);
    bytes.extend_from_slice(&64u32.to_le_bytes());
    bytes.extend_from_slice(&[0u8; 4]);
    assert!(matches!(
        parse_image(&bytes),
        Err(Refusal::Truncated { .. })
    ));
    // Entry size past the cap.
    let mut bytes = image(ImageKind::Pstree, &[]);
    bytes.extend_from_slice(&((MAX_ENTRY_BYTES + 1) as u32).to_le_bytes());
    assert_eq!(
        parse_image(&bytes),
        Err(Refusal::EntryTooLarge {
            size: MAX_ENTRY_BYTES + 1
        })
    );
    // Wrong kind for the decoder.
    let bytes = image(ImageKind::Pstree, &[]);
    assert_eq!(
        parse_inventory(&bytes),
        Err(Refusal::WrongKind {
            expected: ImageKind::Inventory,
            got: ImageKind::Pstree
        })
    );
}

fn fdinfo_entry(id: u32, raw_type: u32, fd: u32) -> Vec<u8> {
    let mut e = Vec::new();
    field_varint(1, u64::from(id), &mut e);
    field_varint(2, 0, &mut e); // flags
    field_varint(3, u64::from(raw_type), &mut e);
    field_varint(4, u64::from(fd), &mut e);
    e
}

#[test]
fn fdinfo_parses_and_unknown_type_refuses() {
    let bytes = image(
        ImageKind::Fdinfo,
        &[fdinfo_entry(1, 1, 3), fdinfo_entry(2, 2, 4)],
    );
    let fds = parse_fdinfo(&bytes).expect("fdinfo");
    assert_eq!(fds[0].fd_type, FdType::Reg);
    assert_eq!(fds[1].fd_type, FdType::Pipe);

    let bytes = image(ImageKind::Fdinfo, &[fdinfo_entry(9, 77, 5)]);
    assert_eq!(
        parse_fdinfo(&bytes),
        Err(Refusal::UnknownFdType { fd: 5, got: 77 })
    );
}

fn inet_entry(proto: u32, state: u32, dst_port: u32) -> Vec<u8> {
    let mut e = Vec::new();
    field_varint(1, 7, &mut e); // id
    field_varint(2, 12345, &mut e); // ino
    field_varint(3, 2, &mut e); // family AF_INET
    field_varint(4, 1, &mut e); // type SOCK_STREAM
    field_varint(5, u64::from(proto), &mut e);
    field_varint(6, u64::from(state), &mut e);
    field_varint(7, 40000, &mut e); // src_port
    field_varint(8, u64::from(dst_port), &mut e);
    e
}

#[test]
fn connected_tcp_refuses_listening_and_udp_pass() {
    let fd = FdinfoEntry {
        id: 7,
        flags: 0,
        fd_type: FdType::InetSk,
        fd: 6,
    };
    let connected =
        parse_inet_sk_head(&inet_entry(IPPROTO_TCP, TCP_ESTABLISHED, 443)).expect("inet head");
    match classify_fd(&fd, Some(&connected), None) {
        FdDisposition::Refuse(Refusal::UnsupportedFd { fd: 6, what }) => {
            assert!(what.contains("connected TCP"), "{what}");
        }
        other => panic!("expected connected-TCP refusal, got {other:?}"),
    }
    let listening = parse_inet_sk_head(&inet_entry(IPPROTO_TCP, TCP_LISTEN, 0)).expect("inet head");
    assert_eq!(
        classify_fd(&fd, Some(&listening), None),
        FdDisposition::Restorable
    );
    // UDP: proto 17, state field carries no TCP meaning.
    let udp = parse_inet_sk_head(&inet_entry(17, 7, 53)).expect("inet head");
    assert_eq!(
        classify_fd(&fd, Some(&udp), None),
        FdDisposition::Restorable
    );
}

#[test]
fn ext_and_bpfmap_fds_refuse_named() {
    // io_uring ring: no fd_types value exists for it; it lands in EXT
    // and must be refused by name. No io_uring support is scoped.
    let io_uring = FdinfoEntry {
        id: 3,
        flags: 0,
        fd_type: FdType::Ext,
        fd: 9,
    };
    match classify_fd(&io_uring, None, Some("io_uring ring")) {
        FdDisposition::Refuse(Refusal::UnsupportedFd { fd: 9, what }) => {
            assert!(what.contains("io_uring ring"), "{what}");
        }
        other => panic!("expected io_uring refusal, got {other:?}"),
    }
    // GPU device fd, same path.
    let gpu = FdinfoEntry {
        fd: 10,
        ..io_uring.clone()
    };
    match classify_fd(&gpu, None, Some("/dev/dri/card0")) {
        FdDisposition::Refuse(Refusal::UnsupportedFd { fd: 10, what }) => {
            assert!(what.contains("/dev/dri/card0"), "{what}");
        }
        other => panic!("expected GPU refusal, got {other:?}"),
    }
    let bpf = FdinfoEntry {
        id: 4,
        flags: 0,
        fd_type: FdType::BpfMap,
        fd: 11,
    };
    assert!(matches!(
        classify_fd(&bpf, None, None),
        FdDisposition::Refuse(Refusal::UnsupportedFd { fd: 11, .. })
    ));
}

#[test]
fn fd_table_classification_is_all_or_nothing() {
    let bytes = image(
        ImageKind::Fdinfo,
        &[
            fdinfo_entry(1, 1, 0),  // REG stdio-ish
            fdinfo_entry(2, 1, 1),  // REG
            fdinfo_entry(3, 16, 9), // EXT (io_uring)
        ],
    );
    let fds = parse_fdinfo(&bytes).expect("fdinfo");
    let err = classify_fd_table(&fds, &|_| None, &|id| {
        (id == 3).then(|| "io_uring ring".to_string())
    })
    .expect_err("EXT fd must refuse the whole table");
    assert!(err.to_string().contains("fd 9"), "{err}");
    assert!(err.to_string().contains("io_uring"), "{err}");
}

#[test]
fn malformed_wire_refuses() {
    // Field 1 as fixed32 where inventory expects varint img_version:
    // wrong wire shape is refuse-unknown, not a guess.
    let mut e = Vec::new();
    varint((1 << 3) | 5, &mut e);
    e.extend_from_slice(&2u32.to_le_bytes());
    let bytes = image(ImageKind::Inventory, &[e]);
    assert!(parse_inventory(&bytes).is_err());
    // Truncated varint.
    let bytes = image(ImageKind::Inventory, &[vec![0x08, 0x80]]);
    assert!(matches!(
        parse_inventory(&bytes),
        Err(Refusal::BadWire { .. })
    ));
    // Missing required img_version.
    let bytes = image(ImageKind::Inventory, &[Vec::new()]);
    assert_eq!(
        parse_inventory(&bytes),
        Err(Refusal::MissingField {
            message: "inventory_entry",
            field: 1
        })
    );
}
