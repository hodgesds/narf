// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! VXLAN link-kind ABI model (#4078 remainder).
//!
//! dummy/veth/macvlan link kinds landed; vxlan is the next
//! ranked kind. This module is its ABI core from Linux
//! `drivers/net/vxlan/` and `include/uapi/linux/if_link.h`: the
//! `IFLA_VXLAN_*` attribute validation (VNI range, port defaults,
//! source-port range, ageing), and the 8-byte VXLAN header codec
//! with the I-flag/VNI layout. Registering the link kind and the
//! UDP datapath/FDB remain the #4078 remainder.

/// Default VXLAN UDP destination port (IANA).
pub const DEFAULT_PORT: u16 = 4789;
/// Largest valid VNI (24-bit).
pub const MAX_VNI: u32 = 0x00ff_ffff;
/// VXLAN header length.
pub const HEADER_LEN: usize = 8;
/// Header flag: VNI present (`VXLAN_HF_VNI`).
pub const HF_VNI: u8 = 0x08;

/// Validated VXLAN link parameters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VxlanParams {
    /// Virtual network identifier (0..=MAX_VNI).
    pub vni: u32,
    /// UDP destination port.
    pub dst_port: u16,
    /// Source port range low (0 = kernel default).
    pub src_port_min: u16,
    /// Source port range high (0 = kernel default).
    pub src_port_max: u16,
    /// FDB learning enabled.
    pub learning: bool,
    /// ARP proxy enabled.
    pub proxy: bool,
    /// Remote checksum offload.
    pub rsc: bool,
    /// L2 miss notification.
    pub l2miss: bool,
    /// L3 miss notification.
    pub l3miss: bool,
    /// TTL for outer IP (0 = inherit).
    pub ttl: u8,
    /// TOS for outer IP (0 = inherit).
    pub tos: u8,
    /// FDB ageing seconds (0 = no ageing).
    pub ageing: u32,
}

impl Default for VxlanParams {
    fn default() -> Self {
        Self {
            vni: 0,
            dst_port: DEFAULT_PORT,
            src_port_min: 0,
            src_port_max: 0,
            learning: true,
            proxy: false,
            rsc: false,
            l2miss: false,
            l3miss: false,
            ttl: 0,
            tos: 0,
            ageing: 300,
        }
    }
}

/// Why parameters were refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VxlanError {
    /// VNI above the 24-bit maximum.
    BadVni,
    /// Destination port 0.
    BadPort,
    /// Source range inverted or half-specified.
    BadSrcRange,
    /// Proxy requires learning (Linux refuses proxy without it
    /// in the default configuration path).
    ProxyNeedsLearning,
}

/// Validate link parameters the way `vxlan_newlink` does.
pub fn validate(params: &VxlanParams) -> Result<(), VxlanError> {
    if params.vni > MAX_VNI {
        return Err(VxlanError::BadVni);
    }
    if params.dst_port == 0 {
        return Err(VxlanError::BadPort);
    }
    match (params.src_port_min, params.src_port_max) {
        (0, 0) => {}
        (min, max) if min > 0 && max >= min => {}
        _ => return Err(VxlanError::BadSrcRange),
    }
    if params.proxy && !params.learning {
        return Err(VxlanError::ProxyNeedsLearning);
    }
    Ok(())
}

/// Encode the VXLAN header for `vni`.
pub fn encode_header(vni: u32) -> Option<[u8; HEADER_LEN]> {
    if vni > MAX_VNI {
        return None;
    }
    let mut out = [0u8; HEADER_LEN];
    out[0] = HF_VNI;
    out[4] = u8::try_from(vni >> 16).ok()?;
    out[5] = u8::try_from((vni >> 8) & 0xff).ok()?;
    out[6] = u8::try_from(vni & 0xff).ok()?;
    Some(out)
}

/// Decode a VXLAN header, returning the VNI. Headers without the
/// I-flag or with reserved bits set refuse.
pub fn decode_header(data: &[u8]) -> Option<u32> {
    if data.len() < HEADER_LEN {
        return None;
    }
    if data[0] & HF_VNI == 0 || data[0] & !HF_VNI != 0 {
        return None;
    }
    if data[1] != 0 || data[2] != 0 || data[3] != 0 || data[7] != 0 {
        return None;
    }
    Some((u32::from(data[4]) << 16) | (u32::from(data[5]) << 8) | u32::from(data[6]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_and_validation() {
        let p = VxlanParams {
            vni: 100,
            ..VxlanParams::default()
        };
        assert_eq!(validate(&p), Ok(()));
        assert_eq!(p.dst_port, 4789);
        let bad = VxlanParams {
            vni: MAX_VNI + 1,
            ..VxlanParams::default()
        };
        assert_eq!(validate(&bad), Err(VxlanError::BadVni));
        let bad = VxlanParams {
            src_port_min: 5000,
            src_port_max: 4000,
            ..VxlanParams::default()
        };
        assert_eq!(validate(&bad), Err(VxlanError::BadSrcRange));
        let bad = VxlanParams {
            proxy: true,
            learning: false,
            ..VxlanParams::default()
        };
        assert_eq!(validate(&bad), Err(VxlanError::ProxyNeedsLearning));
    }

    #[test]
    fn header_codec() {
        let h = encode_header(0x01_02_03).expect("valid");
        assert_eq!(h, [HF_VNI, 0, 0, 0, 0x01, 0x02, 0x03, 0]);
        assert_eq!(decode_header(&h), Some(0x01_02_03));
        assert!(encode_header(MAX_VNI + 1).is_none());
        let mut bad = h;
        bad[0] = 0;
        assert_eq!(decode_header(&bad), None, "I-flag clear");
        let mut bad = h;
        bad[7] = 1;
        assert_eq!(decode_header(&bad), None, "reserved byte set");
    }
}

// ── kernel smoke ─────────────────────────────────────────────────
#[cfg(any(test, feature = "kernel-test"))]
mod kernel_smoke {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_vxlan() -> TestResult {
        match encode_header(42).and_then(|h| decode_header(&h)) {
            Some(42) => TestResult::Pass,
            _ => TestResult::Fail("vxlan header codec wrong"),
        }
    }
    kernel_test_in!("net/vxlan", smoke_vxlan);
}
