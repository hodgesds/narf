//! Native Rust checks for the production ATOM display parser.
//! rustc --edition=2021 --test verification/data/musl-demo/atom_display_host.rs -o /tmp/atom-display-tests
//! rustc --edition=2021 verification/data/musl-demo/atom_display_host.rs -o /tmp/atom-display-host
//! /tmp/atom-display-host /path/to/cached-vbios.bin
#![allow(dead_code)]
#[path = "../../../drivers/gpu/src/amdgpu_atom_displayobj.rs"]
mod amdgpu_atom_displayobj;
#[path = "../../../drivers/gpu/src/amdgpu_atombios.rs"]
mod amdgpu_atombios;
#[path = "../../../drivers/gpu/src/atombios/mod.rs"]
mod atombios;

use amdgpu_atom_displayobj::DisplayObjectTable;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let path = std::env::args()
        .nth(1)
        .ok_or("supply a cached VBIOS file")?;
    let bytes = std::fs::read(path)?;
    let mut table = DisplayObjectTable::from_vbios(&bytes).map_err(|e| format!("{e:?}"))?;
    println!("declared paths={}", table.path_count());
    let mut count = 0;
    while let Some((path, chain)) = table.next_with_chain() {
        println!("{path:?} encoders={:?}", chain.collect::<Vec<_>>());
        count += 1;
    }
    println!("connector paths={count}");
    if count == 0 {
        return Err("no connector paths".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use amdgpu_atom_displayobj::ConnectorKind;
    fn put16(b: &mut [u8], p: usize, v: u16) {
        b[p..p + 2].copy_from_slice(&v.to_le_bytes());
    }
    fn image(revision: u8) -> Vec<u8> {
        let mut b = vec![0; 1024];
        b[..2].copy_from_slice(&[0x55, 0xaa]);
        put16(&mut b, 0x48, 0x80);
        put16(&mut b, 0x80, 36);
        b[0x82..0x88].copy_from_slice(&[2, 1, b'A', b'T', b'O', b'M']);
        put16(&mut b, 0xa0, 0xc0);
        put16(&mut b, 0xc0, 50);
        b[0xc2..0xc4].copy_from_slice(&[2, 1]);
        put16(&mut b, 0xc4 + 22 * 2, 0x100);
        put16(&mut b, 0x100, 8 + 4 * 16);
        b[0x102..0x104].copy_from_slice(&[1, revision]);
        b[0x106] = 4;
        for (i, (conn, encoder, tag)) in [
            (0x3114, 0x211e, 2),
            (0x3213, 0x2220, 128),
            (0, 0x2121, 0),
            (0x7103, 0, 0),
        ]
        .into_iter()
        .enumerate()
        {
            let p = 0x108 + i * 16;
            put16(&mut b, p, conn);
            put16(&mut b, p + 2, 0x8000); // record offset is never a path size
            put16(&mut b, p + 4, encoder);
            put16(&mut b, p + 6, 0x2120); // external encoder in1.4; reserved in1.5
            put16(&mut b, p + 12, tag);
        }
        b
    }
    #[test]
    fn atomfirmware_selects_slot22_and_fixed_stride() {
        let b = image(4);
        let mut t = DisplayObjectTable::from_vbios(&b).unwrap();
        let (edp, c) = t.next_with_chain().unwrap();
        assert_eq!(edp.connector_kind, ConnectorKind::Edp);
        assert_eq!(edp.device_tag, 2);
        assert_eq!(c.filter(|p| p.is_encoder()).count(), 2);
        let (dp, _) = t.next_with_chain().unwrap();
        assert_eq!(dp.connector_kind, ConnectorKind::Dp);
        assert_eq!(dp.connector_index, 2);
        assert_eq!(dp.device_tag, 128);
        assert!(t.next_with_chain().is_none());
        t.rewind();
        assert_eq!(t.count(), 2);
    }
    #[test]
    fn atomfirmware15_does_not_expose_reserved_word_as_encoder() {
        let b = image(5);
        let mut t = DisplayObjectTable::from_vbios(&b).unwrap();
        let (_, c) = t.next_with_chain().unwrap();
        assert_eq!(c.filter(|p| p.is_encoder()).count(), 1);
        assert_eq!(t.chain_at(8, 16).filter(|p| p.is_encoder()).count(), 1);
    }
    #[test]
    fn modern_directory_never_falls_back_to_legacy_slot() {
        let mut b = image(4);
        put16(&mut b, 0xc4 + 22 * 2, 0);
        put16(&mut b, 0xc4 + 5 * 2, 0x100);
        assert!(DisplayObjectTable::from_vbios(&b).is_err());
    }
    #[test]
    fn unknown_modern_directory_does_not_select_legacy_slot() {
        let mut b = image(4);
        b[0xc3] = 2;
        put16(&mut b, 0xc4 + 5 * 2, 0x100);
        assert!(DisplayObjectTable::from_vbios(&b).is_err());
    }
    #[test]
    fn atomfirmware_rejects_bad_version_and_truncated_path_array() {
        for rev in [0, 3, 6, 255] {
            assert!(DisplayObjectTable::from_vbios(&image(rev)).is_err());
        }
        let mut b = image(4);
        put16(&mut b, 0x100, 8 + 4 * 16 - 1);
        assert!(DisplayObjectTable::from_vbios(&b).is_err());
        let mut b = image(4);
        b[0x106] = 255;
        assert!(DisplayObjectTable::from_vbios(&b).is_err());
    }
}
