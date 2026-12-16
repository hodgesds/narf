// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

use std::{env, fs, path::PathBuf};

/// Ed25519 public-key length.
const ED25519_KEY_LEN: usize = 32;
/// ML-DSA-65 encoded public-key length (FIPS 204 Table 2).
const MLDSA65_KEY_LEN: usize = 1952;

fn parse_key_lines(text: &str, len: usize) -> Result<Vec<Vec<u8>>, String> {
    let mut keys = Vec::new();
    for (line_number, line) in text.lines().enumerate() {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.len() != 2 * len || !line.is_ascii() {
            return Err(format!(
                "line {}: expected a {}-digit public key",
                line_number + 1,
                2 * len
            ));
        }
        let mut key = vec![0; len];
        for (i, byte) in key.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&line[2 * i..2 * i + 2], 16)
                .map_err(|_| format!("line {}: invalid hex public key", line_number + 1))?;
        }
        if key.iter().all(|&b| b == 0) {
            return Err(format!("line {}: zero public key", line_number + 1));
        }
        if !keys.contains(&key) {
            keys.push(key);
        }
        if keys.len() > 32 {
            return Err("at most 32 trusted module public keys are allowed".into());
        }
    }
    if keys.is_empty() {
        return Err("configured trusted-key file contains no keys".into());
    }
    Ok(keys)
}

fn parse_keys(text: &str) -> Result<Vec<[u8; 32]>, String> {
    Ok(parse_key_lines(text, ED25519_KEY_LEN)?
        .into_iter()
        .map(|k| k.try_into().expect("checked length"))
        .collect())
}

fn parse_mldsa_keys(text: &str) -> Result<Vec<Vec<u8>>, String> {
    parse_key_lines(text, MLDSA65_KEY_LEN)
}

fn parse_policy(value: Option<&str>) -> Result<&'static str, String> {
    match value.map(str::trim) {
        None | Some("") | Some("any") => Ok("Any"),
        Some("pq") => Ok("RequirePq"),
        Some("dual") => Ok("RequireDual"),
        Some(other) => Err(format!(
            "NARF_MODULE_SIGNATURE_POLICY={other}: expected any, pq or dual"
        )),
    }
}

fn read_key_file<T>(var: &str, parse: fn(&str) -> Result<T, String>) -> Option<T> {
    println!("cargo:rerun-if-env-changed={var}");
    let path = PathBuf::from(env::var_os(var)?);
    assert!(path.is_absolute(), "{var} must be an absolute path");
    println!("cargo:rerun-if-changed={}", path.display());
    let text = fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("read {var} trusted module public keys: {e}"));
    Some(parse(&text).unwrap_or_else(|e| panic!("parse {var} trusted module public keys: {e}")))
}

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-env-changed=NARF_MODULE_SIGNATURE_POLICY");
    let keys = read_key_file("NARF_MODULE_TRUSTED_KEYS", parse_keys).unwrap_or_default();
    let mldsa_keys =
        read_key_file("NARF_MODULE_TRUSTED_MLDSA_KEYS", parse_mldsa_keys).unwrap_or_default();
    let policy = env::var("NARF_MODULE_SIGNATURE_POLICY").ok();
    let policy = parse_policy(policy.as_deref()).expect("module signature policy");
    let mut code = format!("const BUILD_TRUSTED_KEYS: &[[u8; 32]] = &{keys:?};\n");
    code.push_str("const BUILD_TRUSTED_MLDSA_KEYS: &[&[u8]] = &[\n");
    for key in &mldsa_keys {
        code.push_str(&format!("    &{key:?},\n"));
    }
    code.push_str("];\n");
    code.push_str(&format!(
        "const BUILD_SIGNATURE_POLICY: SignaturePolicy = SignaturePolicy::{policy};\n"
    ));
    let output = PathBuf::from(env::var_os("OUT_DIR").expect("OUT_DIR"));
    fs::write(output.join("trusted_keys.rs"), code).expect("write trusted module public keys");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explicit_keys_comments_and_duplicates() {
        let key = "12".repeat(32);
        assert_eq!(
            parse_keys(&format!("# deployment\n{key}\n{key} # duplicate\n")).unwrap(),
            vec![[0x12; 32]]
        );
    }

    #[test]
    fn malformed_configuration_fails_closed() {
        for value in [
            String::new(),
            "# comment".into(),
            "00".repeat(32),
            "0g".repeat(32),
            "f".repeat(63),
            "é".repeat(32),
        ] {
            assert!(parse_keys(&value).is_err());
        }
        let too_many = (1..=33).map(|n| format!("{n:064x}\n")).collect::<String>();
        assert!(parse_keys(&too_many).is_err());
    }

    #[test]
    fn mldsa_keys_are_full_length_hex() {
        let key = "ab".repeat(MLDSA65_KEY_LEN);
        let keys = parse_mldsa_keys(&format!("# pq\n{key}\n{key}\n")).unwrap();
        assert_eq!(keys, vec![vec![0xab; MLDSA65_KEY_LEN]]);
        // An Ed25519 key is not an ML-DSA key, and vice versa.
        assert!(parse_mldsa_keys(&"12".repeat(32)).is_err());
        assert!(parse_keys(&key).is_err());
        assert!(parse_mldsa_keys(&"00".repeat(MLDSA65_KEY_LEN)).is_err());
        assert!(parse_mldsa_keys(&"ab".repeat(MLDSA65_KEY_LEN - 1)).is_err());
    }

    #[test]
    fn signature_policy_values() {
        assert_eq!(parse_policy(None), Ok("Any"));
        assert_eq!(parse_policy(Some("any")), Ok("Any"));
        assert_eq!(parse_policy(Some("pq")), Ok("RequirePq"));
        assert_eq!(parse_policy(Some(" dual ")), Ok("RequireDual"));
        assert!(parse_policy(Some("ed25519")).is_err());
    }
}
