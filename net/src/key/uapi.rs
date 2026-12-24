// SPDX-License-Identifier: GPL-2.0-only WITH Linux-syscall-note
// SPDX-FileCopyrightText: NARF contributors
// Linux sources for portions of this file:
// - include/uapi/linux/pfkeyv2.h (GPL-2.0-only WITH Linux-syscall-note)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/include/uapi/linux/pfkeyv2.h
//   Original authors: none named in the Linux source file header at v7.3-rc4 — see history: https://github.com/torvalds/linux/commits/v7.3-rc4/include/uapi/linux/pfkeyv2.h
//   (the RFC 2367 message, extension and algorithm numbers and the
//   packed `struct sadb_*` layouts)
// - include/uapi/linux/ipsec.h (GPL-2.0-only WITH Linux-syscall-note)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/include/uapi/linux/ipsec.h
//   Original authors: none named in the Linux source file header at v7.3-rc4 — see history: https://github.com/torvalds/linux/commits/v7.3-rc4/include/uapi/linux/ipsec.h
//   (the KAME `IPSEC_MODE_*`, `IPSEC_DIR_*`, `IPSEC_POLICY_*` and
//   `IPSEC_LEVEL_*` values)
// Modified for NARF. Attribution updated 2026-12-16.
// License texts are in the repository LICENSES directory.

//! The PF_KEY v2 wire ABI (RFC 2367 with the Linux/KAME `SADB_X_*`
//! extensions): message types, extension types, SA types, algorithm ids
//! and the sizes of the packed structures. Every structure is packed and
//! host-endian, except the SPI and the ports, which are network order.
//! Lengths in `sadb_msg_len` and `sadb_ext_len` count 64-bit words;
//! `sadb_x_ipsecrequest_len` counts bytes.

/// `PF_KEY_V2`.
pub const PF_KEY_V2: u8 = 2;
/// `AF_KEY` / `PF_KEY` (`include/linux/socket.h`).
pub const AF_KEY: u16 = 15;

/// `SADB_*` message types.
pub const SADB_RESERVED: u8 = 0;
pub const SADB_GETSPI: u8 = 1;
pub const SADB_UPDATE: u8 = 2;
pub const SADB_ADD: u8 = 3;
pub const SADB_DELETE: u8 = 4;
pub const SADB_GET: u8 = 5;
pub const SADB_ACQUIRE: u8 = 6;
pub const SADB_REGISTER: u8 = 7;
pub const SADB_EXPIRE: u8 = 8;
pub const SADB_FLUSH: u8 = 9;
pub const SADB_DUMP: u8 = 10;
pub const SADB_X_PROMISC: u8 = 11;
pub const SADB_X_PCHANGE: u8 = 12;
pub const SADB_X_SPDUPDATE: u8 = 13;
pub const SADB_X_SPDADD: u8 = 14;
pub const SADB_X_SPDDELETE: u8 = 15;
pub const SADB_X_SPDGET: u8 = 16;
pub const SADB_X_SPDACQUIRE: u8 = 17;
pub const SADB_X_SPDDUMP: u8 = 18;
pub const SADB_X_SPDFLUSH: u8 = 19;
pub const SADB_X_SPDSETIDX: u8 = 20;
pub const SADB_X_SPDEXPIRE: u8 = 21;
pub const SADB_X_SPDDELETE2: u8 = 22;
pub const SADB_X_NAT_T_NEW_MAPPING: u8 = 23;
pub const SADB_X_MIGRATE: u8 = 24;
pub const SADB_MAX: u8 = 24;

/// `sadb_sa_flags`.
pub const SADB_SAFLAGS_PFS: u32 = 1;
pub const SADB_SAFLAGS_NOPMTUDISC: u32 = 0x2000_0000;
pub const SADB_SAFLAGS_DECAP_DSCP: u32 = 0x4000_0000;
pub const SADB_SAFLAGS_NOECN: u32 = 0x8000_0000;

/// `sadb_sa_state`.
pub const SADB_SASTATE_LARVAL: u8 = 0;
pub const SADB_SASTATE_MATURE: u8 = 1;
pub const SADB_SASTATE_DYING: u8 = 2;
pub const SADB_SASTATE_DEAD: u8 = 3;

/// `sadb_msg_satype`.
pub const SADB_SATYPE_UNSPEC: u8 = 0;
pub const SADB_SATYPE_AH: u8 = 2;
pub const SADB_SATYPE_ESP: u8 = 3;
pub const SADB_SATYPE_RSVP: u8 = 5;
pub const SADB_SATYPE_OSPFV2: u8 = 6;
pub const SADB_SATYPE_RIPV2: u8 = 7;
pub const SADB_SATYPE_MIP: u8 = 8;
pub const SADB_X_SATYPE_IPCOMP: u8 = 9;
pub const SADB_SATYPE_MAX: u8 = 9;

/// Authentication algorithms (`sadb_sa_auth`, `sadb_alg_id`).
pub const SADB_AALG_NONE: u8 = 0;
pub const SADB_AALG_MD5HMAC: u8 = 2;
pub const SADB_AALG_SHA1HMAC: u8 = 3;
pub const SADB_X_AALG_SHA2_256HMAC: u8 = 5;
pub const SADB_X_AALG_SHA2_384HMAC: u8 = 6;
pub const SADB_X_AALG_SHA2_512HMAC: u8 = 7;
pub const SADB_X_AALG_RIPEMD160HMAC: u8 = 8;
pub const SADB_X_AALG_AES_XCBC_MAC: u8 = 9;
pub const SADB_X_AALG_SM3_256HMAC: u8 = 10;
pub const SADB_X_AALG_NULL: u8 = 251;
pub const SADB_AALG_MAX: u8 = 251;

/// Encryption algorithms (`sadb_sa_encrypt`, `sadb_alg_id`).
pub const SADB_EALG_NONE: u8 = 0;
pub const SADB_EALG_DESCBC: u8 = 2;
pub const SADB_EALG_3DESCBC: u8 = 3;
pub const SADB_X_EALG_CASTCBC: u8 = 6;
pub const SADB_X_EALG_BLOWFISHCBC: u8 = 7;
pub const SADB_EALG_NULL: u8 = 11;
pub const SADB_X_EALG_AESCBC: u8 = 12;
pub const SADB_X_EALG_AESCTR: u8 = 13;
pub const SADB_X_EALG_AES_CCM_ICV8: u8 = 14;
pub const SADB_X_EALG_AES_CCM_ICV12: u8 = 15;
pub const SADB_X_EALG_AES_CCM_ICV16: u8 = 16;
pub const SADB_X_EALG_AES_GCM_ICV8: u8 = 18;
pub const SADB_X_EALG_AES_GCM_ICV12: u8 = 19;
pub const SADB_X_EALG_AES_GCM_ICV16: u8 = 20;
pub const SADB_X_EALG_CAMELLIACBC: u8 = 22;
pub const SADB_X_EALG_NULL_AES_GMAC: u8 = 23;
pub const SADB_X_EALG_SM4CBC: u8 = 24;
pub const SADB_X_EALG_SERPENTCBC: u8 = 252;
pub const SADB_X_EALG_TWOFISHCBC: u8 = 253;
pub const SADB_EALG_MAX: u8 = 253;

/// Compression algorithms (`sadb_sa_encrypt` of an IPComp SA).
pub const SADB_X_CALG_NONE: u8 = 0;
pub const SADB_X_CALG_OUI: u8 = 1;
pub const SADB_X_CALG_DEFLATE: u8 = 2;
pub const SADB_X_CALG_LZS: u8 = 3;
pub const SADB_X_CALG_LZJH: u8 = 4;
pub const SADB_X_CALG_MAX: u8 = 4;

/// Extension header types (`sadb_ext_type`).
pub const SADB_EXT_RESERVED: u16 = 0;
pub const SADB_EXT_SA: u16 = 1;
pub const SADB_EXT_LIFETIME_CURRENT: u16 = 2;
pub const SADB_EXT_LIFETIME_HARD: u16 = 3;
pub const SADB_EXT_LIFETIME_SOFT: u16 = 4;
pub const SADB_EXT_ADDRESS_SRC: u16 = 5;
pub const SADB_EXT_ADDRESS_DST: u16 = 6;
pub const SADB_EXT_ADDRESS_PROXY: u16 = 7;
pub const SADB_EXT_KEY_AUTH: u16 = 8;
pub const SADB_EXT_KEY_ENCRYPT: u16 = 9;
pub const SADB_EXT_IDENTITY_SRC: u16 = 10;
pub const SADB_EXT_IDENTITY_DST: u16 = 11;
pub const SADB_EXT_SENSITIVITY: u16 = 12;
pub const SADB_EXT_PROPOSAL: u16 = 13;
pub const SADB_EXT_SUPPORTED_AUTH: u16 = 14;
pub const SADB_EXT_SUPPORTED_ENCRYPT: u16 = 15;
pub const SADB_EXT_SPIRANGE: u16 = 16;
pub const SADB_X_EXT_KMPRIVATE: u16 = 17;
pub const SADB_X_EXT_POLICY: u16 = 18;
pub const SADB_X_EXT_SA2: u16 = 19;
pub const SADB_X_EXT_NAT_T_TYPE: u16 = 20;
pub const SADB_X_EXT_NAT_T_SPORT: u16 = 21;
pub const SADB_X_EXT_NAT_T_DPORT: u16 = 22;
pub const SADB_X_EXT_NAT_T_OA: u16 = 23;
pub const SADB_X_EXT_SEC_CTX: u16 = 24;
pub const SADB_X_EXT_KMADDRESS: u16 = 25;
pub const SADB_X_EXT_FILTER: u16 = 26;
pub const SADB_EXT_MAX: u16 = 26;

/// `IPSEC_MODE_*`.
pub const IPSEC_MODE_ANY: u8 = 0;
pub const IPSEC_MODE_TRANSPORT: u8 = 1;
pub const IPSEC_MODE_TUNNEL: u8 = 2;
pub const IPSEC_MODE_BEET: u8 = 3;
pub const IPSEC_MODE_IPTFS: u8 = 4;

/// `IPSEC_DIR_*` (`sadb_x_policy_dir`).
pub const IPSEC_DIR_ANY: u8 = 0;
pub const IPSEC_DIR_INBOUND: u8 = 1;
pub const IPSEC_DIR_OUTBOUND: u8 = 2;
pub const IPSEC_DIR_FWD: u8 = 3;
pub const IPSEC_DIR_MAX: u8 = 4;

/// `IPSEC_POLICY_*` (`sadb_x_policy_type`).
pub const IPSEC_POLICY_DISCARD: u16 = 0;
pub const IPSEC_POLICY_NONE: u16 = 1;
pub const IPSEC_POLICY_IPSEC: u16 = 2;
pub const IPSEC_POLICY_ENTRUST: u16 = 3;
pub const IPSEC_POLICY_BYPASS: u16 = 4;

/// `IPSEC_LEVEL_*` (`sadb_x_ipsecrequest_level`).
pub const IPSEC_LEVEL_DEFAULT: u8 = 0;
pub const IPSEC_LEVEL_USE: u8 = 1;
pub const IPSEC_LEVEL_REQUIRE: u8 = 2;
pub const IPSEC_LEVEL_UNIQUE: u8 = 3;

/// `IPSEC_MANUAL_REQID_MAX`: reqids above it are the kernel's to give.
pub const IPSEC_MANUAL_REQID_MAX: u32 = 0x3fff;

/// Structure sizes (`sizeof`, all packed).
pub const SADB_MSG_LEN: usize = 16;
pub const SADB_EXT_HDR_LEN: usize = 4;
pub const SADB_SA_LEN: usize = 16;
pub const SADB_LIFETIME_LEN: usize = 32;
pub const SADB_ADDRESS_LEN: usize = 8;
pub const SADB_KEY_LEN: usize = 8;
pub const SADB_IDENT_LEN: usize = 16;
pub const SADB_SENS_LEN: usize = 16;
pub const SADB_PROP_LEN: usize = 8;
pub const SADB_COMB_LEN: usize = 72;
pub const SADB_SUPPORTED_LEN: usize = 8;
pub const SADB_ALG_LEN: usize = 8;
pub const SADB_SPIRANGE_LEN: usize = 16;
pub const SADB_X_KMPRIVATE_LEN: usize = 8;
pub const SADB_X_SA2_LEN: usize = 16;
pub const SADB_X_POLICY_LEN: usize = 16;
pub const SADB_X_IPSECREQUEST_LEN: usize = 16;
pub const SADB_X_NAT_T_TYPE_LEN: usize = 8;
pub const SADB_X_NAT_T_PORT_LEN: usize = 8;
pub const SADB_X_SEC_CTX_LEN: usize = 8;
pub const SADB_X_KMADDRESS_LEN: usize = 8;
pub const SADB_X_FILTER_LEN: usize = 40;

/// `sizeof(struct sockaddr_in)` / `sizeof(struct sockaddr_in6)`.
pub const SOCKADDR_IN_LEN: usize = 16;
pub const SOCKADDR_IN6_LEN: usize = 28;

/// The minimum length of each extension type (`sadb_ext_min_len`,
/// indexed by `sadb_ext_type`).
pub const SADB_EXT_MIN_LEN: [usize; SADB_EXT_MAX as usize + 1] = [
    0,                     // RESERVED
    SADB_SA_LEN,           // SA
    SADB_LIFETIME_LEN,     // LIFETIME_CURRENT
    SADB_LIFETIME_LEN,     // LIFETIME_HARD
    SADB_LIFETIME_LEN,     // LIFETIME_SOFT
    SADB_ADDRESS_LEN,      // ADDRESS_SRC
    SADB_ADDRESS_LEN,      // ADDRESS_DST
    SADB_ADDRESS_LEN,      // ADDRESS_PROXY
    SADB_KEY_LEN,          // KEY_AUTH
    SADB_KEY_LEN,          // KEY_ENCRYPT
    SADB_IDENT_LEN,        // IDENTITY_SRC
    SADB_IDENT_LEN,        // IDENTITY_DST
    SADB_SENS_LEN,         // SENSITIVITY
    SADB_PROP_LEN,         // PROPOSAL
    SADB_SUPPORTED_LEN,    // SUPPORTED_AUTH
    SADB_SUPPORTED_LEN,    // SUPPORTED_ENCRYPT
    SADB_SPIRANGE_LEN,     // SPIRANGE
    SADB_X_KMPRIVATE_LEN,  // KMPRIVATE
    SADB_X_POLICY_LEN,     // POLICY
    SADB_X_SA2_LEN,        // SA2
    SADB_X_NAT_T_TYPE_LEN, // NAT_T_TYPE
    SADB_X_NAT_T_PORT_LEN, // NAT_T_SPORT
    SADB_X_NAT_T_PORT_LEN, // NAT_T_DPORT
    SADB_ADDRESS_LEN,      // NAT_T_OA
    SADB_X_SEC_CTX_LEN,    // SEC_CTX
    SADB_X_KMADDRESS_LEN,  // KMADDRESS
    SADB_X_FILTER_LEN,     // FILTER
];
