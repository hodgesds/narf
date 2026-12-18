// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! CTAP2 hmac-secret decision (issue #1007).
//!
//! The suspend token factor derives its secret through the
//! hmac-secret extension. Salt shape and auth requirements
//! are checked here, before any token conversation, so both
//! the fixture and the real path refuse the same malformed
//! requests.

/// Valid salt lengths: one or two 32-byte salts.
pub const SALT_LEN_SINGLE: usize = 32;
pub const SALT_LEN_DOUBLE: usize = 64;
/// Derived secret length per salt.
pub const SECRET_LEN: usize = 32;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct HmacSecretRequest {
    pub salt_len: usize,
    /// PIN/UV auth token presented with the assertion.
    pub pin_uv_auth: bool,
    /// Credential was enrolled with the hmac-secret extension.
    pub credential_supports: bool,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum HmacSecretDecision {
    /// Derive; output is `output_len` bytes.
    Derive {
        output_len: usize,
    },
    BadSaltLength,
    /// hmac-secret requires PIN/UV auth; touch alone is not
    /// enough for a key-derivation oracle.
    AuthRequired,
    CredentialUnsupported,
}

pub fn decide(request: HmacSecretRequest) -> HmacSecretDecision {
    if request.salt_len != SALT_LEN_SINGLE && request.salt_len != SALT_LEN_DOUBLE {
        return HmacSecretDecision::BadSaltLength;
    }
    if !request.credential_supports {
        return HmacSecretDecision::CredentialUnsupported;
    }
    if !request.pin_uv_auth {
        return HmacSecretDecision::AuthRequired;
    }
    HmacSecretDecision::Derive {
        output_len: request.salt_len,
    }
}

/// Whether two derived secrets match, constant-time over the
/// compared bytes so the fixture models the real comparison
/// discipline.
pub fn secrets_match(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() || a.is_empty() {
        return false;
    }
    let mut diff = 0u8;
    for i in 0..a.len() {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req(salt_len: usize) -> HmacSecretRequest {
        HmacSecretRequest {
            salt_len,
            pin_uv_auth: true,
            credential_supports: true,
        }
    }

    #[test]
    fn decision_rules() {
        assert_eq!(
            decide(req(32)),
            HmacSecretDecision::Derive { output_len: 32 }
        );
        assert_eq!(
            decide(req(64)),
            HmacSecretDecision::Derive { output_len: 64 }
        );
        assert_eq!(decide(req(16)), HmacSecretDecision::BadSaltLength);
        let mut r = req(32);
        r.pin_uv_auth = false;
        assert_eq!(decide(r), HmacSecretDecision::AuthRequired);
        r = req(32);
        r.credential_supports = false;
        assert_eq!(decide(r), HmacSecretDecision::CredentialUnsupported);
    }

    #[test]
    fn secret_compare() {
        assert!(secrets_match(&[1, 2, 3], &[1, 2, 3]));
        assert!(!secrets_match(&[1, 2, 3], &[1, 2, 4]));
        assert!(!secrets_match(&[1], &[1, 2]));
        assert!(!secrets_match(&[], &[]));
    }
}
