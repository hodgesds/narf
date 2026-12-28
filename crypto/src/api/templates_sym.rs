// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): crypto/algapi.c, crypto/cipher.c,
// crypto/ecb.c, crypto/cbc.c, crypto/ctr.c, crypto/xctr.c, crypto/cts.c,
// crypto/xts.c, crypto/lrw.c, crypto/essiv.c, crypto/cmac.c,
// crypto/xcbc.c, crypto/ccm.c, crypto/gcm.c, include/crypto/algapi.h.
//   https://github.com/torvalds/linux/tree/v7.3-rc4/crypto
// Linux kernel credits: see LICENSES.md.

//! The block-cipher mode templates (Linux's `ecb`, `cbc`, `ctr`, … in
//! `crypto/`): built on a registry miss over the best tested inner
//! implementations ([`instantiate`], `crypto_lookup_template`), so a
//! name no driver serves (`cbc(des)`, `lrw(aes)`, `ctr(des3_ede)`) or a
//! driver name (`cbc(aes-generic)`) still resolves, and a CPU or
//! offload inner is what the instance runs on.
//!
//! Composition follows Linux 7.3: the argument of `ecb`, `cbc`, `ctr`,
//! `xctr`, `cmac`, `xcbc` and `cbcmac` is a single-block cipher
//! ([`Kind::Cipher`]); `cts` wraps a `cbc(...)` skcipher; `xts` and
//! `lrw` wrap an `ecb(...)` skcipher (an argument that is not one is
//! retried as `ecb(<argument>)`), `xts` taking its tweak cipher by the
//! inner cipher's name; `essiv(<skcipher>,<hash>)` encrypts the IV under
//! the cipher named inside the skcipher's name, keyed with the hash of
//! the key; `gcm(X)` is `gcm_base(ctr(X),ghash)` and `ccm(X)` is
//! `ccm_base(ctr(X),cbcmac(X))`, named `gcm(...)` / `ccm(...)` with
//! driver names `gcm_base(...)` / `ccm_base(...)`; `rfc4106`,
//! `rfc4543` and `rfc4309` wrap a GCM / CCM AEAD. (`rfc3686` lives in
//! [`super::templates_net`] and builds over whatever `ctr(...)` this
//! module provides.) Each instance's name is the template applied to
//! its inners' algorithm names, its driver name the template applied
//! to their driver names, and its priority the inner's (the mean of the
//! two for `gcm_base` and `ccm_base`), as `crypto_inst_setname` and the
//! template constructors set them. A lookup by name or driver name is
//! satisfied only by an instance carrying that name, as Linux's larval
//! is (`gcm(aes-generic)` names no instance and is not found).
//!
//! As for every registration, an instance is registered only if its
//! algorithm name has known-answer vectors ([`super::testmgr`]), which
//! it must pass; above the generic priority it is also fuzzed against
//! the same template over the generic set ([`reference`]).
//!
//! The modes are written from the specifications: SP 800-38A (ECB, CBC,
//! CTR with the whole block as a big-endian counter, as Linux's
//! `crypto_inc`), the XCTR definition of the HCTR2 paper, SP 800-38A
//! Addendum CS3 (Linux's `cts`), IEEE 1619 / SP 800-38E (XTS with
//! ciphertext stealing), the IEEE P1619 LRW draft (`T = K2 ⊗ I` in
//! GF(2^128), Linux's big-endian convention), SP 800-38B (CMAC), RFC
//! 3566 (XCBC), SP 800-38C (CCM with Linux's 16-byte IV), SP 800-38D
//! (GCM), RFC 4106, RFC 4543 and RFC 4309. Nothing branches on or
//! indexes by secret data: GF(2^128) doubling is masked, tags are
//! compared in constant time; counters and LRW's block index are public.

use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;

use narf_lib::tcb_arena::TcbArc;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use super::{
    ready, AeadImpl, AlgInfo, CipherImpl, CipherKey, CryptoError, CryptoFuture, Dir, Entry,
    HashImpl, Imp, Kind, SkcipherImpl, TestState, ALGS, PRIORITY_GENERIC,
};

#[cfg(feature = "kernel")]
#[path = "templates_sym_tests.rs"]
mod tests;

// ── Names ──────────────────────────────────────────────────────────

/// The templates this module instantiates.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Tmpl {
    Ecb,
    Cbc,
    Ctr,
    Xctr,
    Cts,
    Xts,
    Lrw,
    Essiv,
    Cmac,
    Xcbc,
    Cbcmac,
    CcmBase,
    Ccm,
    GcmBase,
    Gcm,
    Rfc4106,
    Rfc4543,
    Rfc4309,
}

impl Tmpl {
    fn kind(self) -> Kind {
        match self {
            Tmpl::Ecb
            | Tmpl::Cbc
            | Tmpl::Ctr
            | Tmpl::Xctr
            | Tmpl::Cts
            | Tmpl::Xts
            | Tmpl::Lrw
            | Tmpl::Essiv => Kind::Skcipher,
            Tmpl::Cmac | Tmpl::Xcbc | Tmpl::Cbcmac => Kind::Hash,
            Tmpl::CcmBase
            | Tmpl::Ccm
            | Tmpl::GcmBase
            | Tmpl::Gcm
            | Tmpl::Rfc4106
            | Tmpl::Rfc4543
            | Tmpl::Rfc4309 => Kind::Aead,
        }
    }

    fn outer(self) -> &'static str {
        match self {
            Tmpl::Ecb => "ecb",
            Tmpl::Cbc => "cbc",
            Tmpl::Ctr => "ctr",
            Tmpl::Xctr => "xctr",
            Tmpl::Cts => "cts",
            Tmpl::Xts => "xts",
            Tmpl::Lrw => "lrw",
            Tmpl::Essiv => "essiv",
            Tmpl::Cmac => "cmac",
            Tmpl::Xcbc => "xcbc",
            Tmpl::Cbcmac => "cbcmac",
            Tmpl::CcmBase => "ccm_base",
            Tmpl::Ccm => "ccm",
            Tmpl::GcmBase => "gcm_base",
            Tmpl::Gcm => "gcm",
            Tmpl::Rfc4106 => "rfc4106",
            Tmpl::Rfc4543 => "rfc4543",
            Tmpl::Rfc4309 => "rfc4309",
        }
    }
}

/// The template `name` instantiates and its arguments.
fn classify(name: &str) -> Option<(Tmpl, Vec<&str>)> {
    let (outer, args) = super::templates_net::split_template(name)?;
    let t = match (outer, args.len()) {
        ("ecb", 1) => Tmpl::Ecb,
        ("cbc", 1) => Tmpl::Cbc,
        ("ctr", 1) => Tmpl::Ctr,
        ("xctr", 1) => Tmpl::Xctr,
        ("cts", 1) => Tmpl::Cts,
        ("xts", 1) => Tmpl::Xts,
        ("lrw", 1) => Tmpl::Lrw,
        ("essiv", 2) => Tmpl::Essiv,
        ("cmac", 1) => Tmpl::Cmac,
        ("xcbc", 1) => Tmpl::Xcbc,
        ("cbcmac", 1) => Tmpl::Cbcmac,
        ("ccm_base", 2) => Tmpl::CcmBase,
        ("ccm", 1) => Tmpl::Ccm,
        ("gcm_base", 2) => Tmpl::GcmBase,
        ("gcm", 1) => Tmpl::Gcm,
        ("rfc4106", 1) => Tmpl::Rfc4106,
        ("rfc4543", 1) => Tmpl::Rfc4543,
        ("rfc4309", 1) => Tmpl::Rfc4309,
        _ => return None,
    };
    Some((t, args))
}

// ── Instantiation ──────────────────────────────────────────────────

/// Where a template's arguments come from.
#[derive(Clone, Copy)]
enum Source {
    /// The registry: the best tested implementation of an algorithm
    /// name, or the one with that driver name, instantiating templates
    /// on a miss ([`super::lookup`]). The inners are recorded as spawns.
    Registry,
    /// The generic set: a registered generic implementation, else the
    /// template over generic inners ([`super::generic_of`]).
    Generic,
    /// Templates all the way down to the generic ciphers and hashes,
    /// even where a generic driver implements a mode itself (the
    /// tests' independent composition).
    Pure,
}

impl Source {
    fn get(self, name: &str, kind: Kind) -> Result<TcbArc<Entry>, CryptoError> {
        match self {
            Source::Registry => super::lookup(name, kind),
            Source::Generic => super::generic_of(name, kind).ok_or(CryptoError::NotFound),
            Source::Pure => pure(name, kind).ok_or(CryptoError::NotFound),
        }
    }
}

/// A built instance: its description, implementation and the entries
/// it was built on.
struct Built {
    info: AlgInfo,
    imp: Imp,
    inners: Vec<TcbArc<Entry>>,
}

/// Instantiate `name` if it is one of this module's templates of `kind`
/// (`None` otherwise): build it over the best tested inners, register
/// it (self-testing it) and return the instance carrying `name` as its
/// algorithm or driver name.
pub(super) fn instantiate(name: &str, kind: Kind) -> Option<Result<TcbArc<Entry>, CryptoError>> {
    let (t, args) = classify(name)?;
    if t.kind() != kind {
        return None;
    }
    Some(instantiate_as(name, t, &args, kind))
}

fn instantiate_as(
    name: &str,
    t: Tmpl,
    args: &[&str],
    kind: Kind,
) -> Result<TcbArc<Entry>, CryptoError> {
    let b = build(t, args, Source::Registry)?;
    if b.info.name != name && b.info.driver != name {
        return Err(CryptoError::NotFound);
    }
    match super::register_instance(b.info, b.imp, b.inners) {
        // `Duplicate`: a racing lookup registered it first, or the name
        // has no vectors (then nothing is found below).
        Ok(()) | Err(CryptoError::Duplicate) => {}
        Err(e) => return Err(e),
    }
    super::best(name, kind)
        .or_else(|| {
            ALGS.lock()
                .iter()
                .find(|e| {
                    e.info.driver == name && e.info.kind == kind && e.state == TestState::Passed
                })
                .cloned()
        })
        .ok_or(CryptoError::NotFound)
}

fn unregistered(b: Built) -> TcbArc<Entry> {
    let mut info = b.info;
    info.priority = PRIORITY_GENERIC;
    info.offload = false;
    TcbArc::new(Entry {
        info,
        imp: b.imp,
        state: TestState::Passed,
        instance: true,
    })
}

/// The template `name` over the generic set, unregistered, as the
/// reference a registration of `name` above the generic priority is
/// fuzzed against when no generic driver implements `name` itself
/// (Linux testmgr's `generic_driver`, e.g. `lrw(ecb(aes-lib))`).
pub(super) fn reference(name: &str, kind: Kind) -> Option<TcbArc<Entry>> {
    let (t, args) = classify(name)?;
    if t.kind() != kind {
        return None;
    }
    let b = build(t, &args, Source::Generic).ok()?;
    (b.info.name == name).then(|| unregistered(b))
}

/// `name` composed of templates down to the generic ciphers and hashes,
/// unregistered; a name that is not a template is the generic
/// implementation.
fn pure(name: &str, kind: Kind) -> Option<TcbArc<Entry>> {
    // The generic set, even if nothing has been looked up yet.
    super::ensure_generic();
    match classify(name) {
        Some((t, args)) if t.kind() == kind => build(t, &args, Source::Pure).ok().map(unregistered),
        _ => super::generic_of(name, kind),
    }
}

fn cipher_of(e: &Entry) -> Result<Arc<dyn CipherImpl>, CryptoError> {
    match &e.imp {
        Imp::Cipher(c) => Ok(c.clone()),
        _ => Err(CryptoError::NotFound),
    }
}

fn skcipher_of(e: &Entry) -> Result<Arc<dyn SkcipherImpl>, CryptoError> {
    match &e.imp {
        Imp::Skcipher(s) => Ok(s.clone()),
        _ => Err(CryptoError::NotFound),
    }
}

fn hash_of(e: &Entry) -> Result<Arc<dyn HashImpl>, CryptoError> {
    match &e.imp {
        Imp::Hash(h) => Ok(h.clone()),
        _ => Err(CryptoError::NotFound),
    }
}

fn aead_of(e: &Entry) -> Result<Arc<dyn AeadImpl>, CryptoError> {
    match &e.imp {
        Imp::Aead(a) => Ok(a.clone()),
        _ => Err(CryptoError::NotFound),
    }
}

/// An instance description: name and driver name as given, the rest
/// from the arguments.
#[allow(clippy::too_many_arguments)]
fn info(
    name: String,
    driver: String,
    kind: Kind,
    priority: u32,
    block: usize,
    out: usize,
    iv: usize,
    keys: Vec<usize>,
    offload: bool,
) -> AlgInfo {
    AlgInfo {
        name,
        driver,
        priority,
        kind,
        block_size: block,
        out_size: out,
        iv_size: iv,
        key_sizes: keys,
        offload,
    }
}

fn build(t: Tmpl, args: &[&str], src: Source) -> Result<Built, CryptoError> {
    match t {
        Tmpl::Ecb | Tmpl::Cbc | Tmpl::Ctr | Tmpl::Xctr => cipher_mode(t, args[0], src),
        Tmpl::Cmac | Tmpl::Xcbc | Tmpl::Cbcmac => cipher_mac(t, args[0], src),
        Tmpl::Cts => cts(args[0], src),
        Tmpl::Xts | Tmpl::Lrw => tweaked(t, args[0], src),
        Tmpl::Essiv => essiv(args[0], args[1], src),
        Tmpl::CcmBase => ccm_base(args[0], args[1], src),
        Tmpl::Ccm => ccm_base(
            &format!("ctr({})", args[0]),
            &format!("cbcmac({})", args[0]),
            src,
        ),
        Tmpl::GcmBase => gcm_base(args[0], args[1], src),
        Tmpl::Gcm => gcm_base(&format!("ctr({})", args[0]), "ghash", src),
        Tmpl::Rfc4106 | Tmpl::Rfc4543 | Tmpl::Rfc4309 => rfc(t, args[0], src),
    }
}

/// `ecb`, `cbc`, `ctr`, `xctr` over a cipher (`crypto/ecb.c`,
/// `cbc.c`, `ctr.c`, `xctr.c`): CTR needs a block of a multiple of 4
/// bytes, XCTR a 16-byte one; CBC a power-of-two block.
fn cipher_mode(t: Tmpl, arg: &str, src: Source) -> Result<Built, CryptoError> {
    let c = src.get(arg, Kind::Cipher)?;
    let bs = c.info.block_size;
    let (mode, block, iv) = match t {
        Tmpl::Ecb => (Mode::Ecb, bs, 0),
        Tmpl::Cbc if bs.is_power_of_two() => (Mode::Cbc, bs, bs),
        Tmpl::Ctr if bs >= 4 && bs % 4 == 0 => (Mode::Ctr, 1, bs),
        Tmpl::Xctr if bs == 16 => (Mode::Xctr, 1, 16),
        _ => return Err(CryptoError::NotFound),
    };
    let imp = Imp::Skcipher(Arc::new(CipherMode {
        cipher: cipher_of(&c)?,
        bs,
        mode,
    }));
    Ok(Built {
        info: info(
            format!("{}({})", t.outer(), c.info.name),
            format!("{}({})", t.outer(), c.info.driver),
            Kind::Skcipher,
            c.info.priority,
            block,
            0,
            iv,
            c.info.key_sizes.clone(),
            c.info.offload,
        ),
        imp,
        inners: vec![c],
    })
}

/// `cmac`, `xcbc`, `cbcmac` over a cipher (`crypto/cmac.c`, `xcbc.c`,
/// `ccm.c`): CMAC on 8- or 16-byte blocks, XCBC on 16-byte blocks of a
/// cipher that takes a 16-byte key, CBC-MAC on any.
fn cipher_mac(t: Tmpl, arg: &str, src: Source) -> Result<Built, CryptoError> {
    let c = src.get(arg, Kind::Cipher)?;
    let bs = c.info.block_size;
    let mac = match t {
        Tmpl::Cmac if bs == 8 || bs == 16 => Mac::Cmac,
        Tmpl::Xcbc if bs == 16 && c.info.key_sizes.contains(&16) => Mac::Xcbc,
        Tmpl::Cbcmac => Mac::Cbcmac,
        _ => return Err(CryptoError::NotFound),
    };
    let imp = Imp::Hash(Arc::new(CipherMac {
        cipher: cipher_of(&c)?,
        bs,
        mac,
    }));
    Ok(Built {
        info: info(
            format!("{}({})", t.outer(), c.info.name),
            format!("{}({})", t.outer(), c.info.driver),
            Kind::Hash,
            c.info.priority,
            bs,
            bs,
            0,
            c.info.key_sizes.clone(),
            c.info.offload,
        ),
        imp,
        inners: vec![c],
    })
}

/// `cts(<cbc skcipher>)` (`crypto/cts.c`): the inner must be named
/// `cbc(...)` with an IV of one block.
fn cts(arg: &str, src: Source) -> Result<Built, CryptoError> {
    let s = src.get(arg, Kind::Skcipher)?;
    let bs = s.info.block_size;
    if !s.info.name.starts_with("cbc(") || s.info.iv_size != bs || bs < 2 {
        return Err(CryptoError::NotFound);
    }
    let imp = Imp::Skcipher(Arc::new(Cts {
        cbc: skcipher_of(&s)?,
        bs,
    }));
    Ok(Built {
        info: info(
            format!("cts({})", s.info.name),
            format!("cts({})", s.info.driver),
            Kind::Skcipher,
            s.info.priority,
            bs,
            0,
            bs,
            s.info.key_sizes.clone(),
            s.info.offload,
        ),
        imp,
        inners: vec![s],
    })
}

/// `xts(...)` and `lrw(...)` (`crypto/xts.c`, `lrw.c`): over an
/// `ecb(<cipher>)` skcipher with 16-byte blocks, the argument tried as
/// an skcipher and then as `ecb(<argument>)`. The instance is named
/// after the cipher (`xts(aes)`); XTS takes its tweak cipher by that
/// cipher's name.
fn tweaked(t: Tmpl, arg: &str, src: Source) -> Result<Built, CryptoError> {
    let s = match src.get(arg, Kind::Skcipher) {
        Ok(s) => s,
        Err(_) => src.get(&format!("ecb({arg})"), Kind::Skcipher)?,
    };
    if s.info.block_size != 16 || s.info.iv_size != 0 || s.info.key_sizes.is_empty() {
        return Err(CryptoError::NotFound);
    }
    let cipher = s
        .info
        .name
        .strip_prefix("ecb(")
        .and_then(|n| n.strip_suffix(')'))
        .ok_or(CryptoError::NotFound)?;
    let ecb = skcipher_of(&s)?;
    let name = format!("{}({cipher})", t.outer());
    let driver = format!("{}({})", t.outer(), s.info.driver);
    let (imp, keys, inners): (Imp, Vec<usize>, Vec<TcbArc<Entry>>) = if t == Tmpl::Xts {
        let c = src.get(cipher, Kind::Cipher)?;
        if c.info.block_size != 16 {
            return Err(CryptoError::NotFound);
        }
        let imp = Imp::Skcipher(Arc::new(Xts {
            ecb,
            tweak: cipher_of(&c)?,
        }));
        let keys = s.info.key_sizes.iter().map(|k| 2 * k).collect();
        (imp, keys, vec![s.clone(), c])
    } else {
        let keys = s.info.key_sizes.iter().map(|k| k + 16).collect();
        (Imp::Skcipher(Arc::new(Lrw { ecb })), keys, vec![s.clone()])
    };
    Ok(Built {
        info: info(
            name,
            driver,
            Kind::Skcipher,
            s.info.priority,
            16,
            0,
            16,
            keys,
            s.info.offload,
        ),
        imp,
        inners,
    })
}

/// `essiv(<skcipher>,<hash>)` (`crypto/essiv.c`, skcipher form): the
/// cipher is the one named inside the skcipher's name (`cbc(aes)` →
/// `aes`); its block must be the skcipher's IV size, the unkeyed hash's
/// digest one of its key sizes.
fn essiv(sk: &str, hash: &str, src: Source) -> Result<Built, CryptoError> {
    let s = src.get(sk, Kind::Skcipher)?;
    let h = src.get(hash, Kind::Hash)?;
    let name = &s.info.name;
    let cipher = name
        .find('(')
        .and_then(|open| name[open + 1..].strip_suffix(')'))
        .ok_or(CryptoError::NotFound)?;
    let c = src.get(cipher, Kind::Cipher)?;
    if super::hash_keyed(&h.info)
        || c.info.block_size != s.info.iv_size
        || !c.info.key_sizes.contains(&h.info.out_size)
    {
        return Err(CryptoError::NotFound);
    }
    let imp = Imp::Skcipher(Arc::new(Essiv {
        inner: skcipher_of(&s)?,
        hash: hash_of(&h)?,
        cipher: cipher_of(&c)?,
    }));
    Ok(Built {
        info: info(
            format!("essiv({},{})", s.info.name, h.info.name),
            format!("essiv({},{})", s.info.driver, h.info.driver),
            Kind::Skcipher,
            s.info.priority,
            s.info.block_size,
            0,
            s.info.iv_size,
            s.info.key_sizes.clone(),
            s.info.offload || h.info.offload,
        ),
        imp,
        inners: vec![s.clone(), h, c],
    })
}

/// The checks `crypto_ccm_create_common` / `crypto_gcm_create_common`
/// make of the CTR inner: named `ctr(...)`, a 16-byte IV, stream (block
/// size 1).
fn ctr_fits(e: &Entry) -> bool {
    e.info.name.starts_with("ctr(") && e.info.iv_size == 16 && e.info.block_size == 1
}

/// `ccm_base(<ctr>,<cbcmac>)` (`crypto/ccm.c`), which `ccm(X)` builds as
/// `ccm_base(ctr(X),cbcmac(X))`: both over the same cipher, a 16-byte
/// MAC; named `ccm(X)`.
fn ccm_base(ctr: &str, mac: &str, src: Source) -> Result<Built, CryptoError> {
    let c = src.get(ctr, Kind::Skcipher)?;
    let m = src.get(mac, Kind::Hash)?;
    let same = m
        .info
        .name
        .strip_prefix("cbcmac(")
        .is_some_and(|rest| Some(rest) == c.info.name.strip_prefix("ctr("));
    if !ctr_fits(&c) || !same || m.info.out_size != 16 || c.info.key_sizes.is_empty() {
        return Err(CryptoError::NotFound);
    }
    let imp = Imp::Aead(Arc::new(Ccm {
        ctr: skcipher_of(&c)?,
        mac: hash_of(&m)?,
    }));
    Ok(Built {
        info: info(
            format!("ccm({}", &c.info.name[4..]),
            format!("ccm_base({},{})", c.info.driver, m.info.driver),
            Kind::Aead,
            (c.info.priority + m.info.priority) / 2,
            1,
            16,
            16,
            c.info.key_sizes.clone(),
            c.info.offload || m.info.offload,
        ),
        imp,
        inners: vec![c.clone(), m],
    })
}

/// `gcm_base(<ctr>,<ghash>)` (`crypto/gcm.c`), which `gcm(X)` builds as
/// `gcm_base(ctr(X),ghash)`; named `gcm(X)`.
fn gcm_base(ctr: &str, ghash: &str, src: Source) -> Result<Built, CryptoError> {
    let c = src.get(ctr, Kind::Skcipher)?;
    let g = src.get(ghash, Kind::Hash)?;
    if !ctr_fits(&c)
        || g.info.name != "ghash"
        || g.info.out_size != 16
        || c.info.key_sizes.is_empty()
    {
        return Err(CryptoError::NotFound);
    }
    let imp = Imp::Aead(Arc::new(Gcm {
        ctr: skcipher_of(&c)?,
        ghash: hash_of(&g)?,
    }));
    Ok(Built {
        info: info(
            format!("gcm({}", &c.info.name[4..]),
            format!("gcm_base({},{})", c.info.driver, g.info.driver),
            Kind::Aead,
            (c.info.priority + g.info.priority) / 2,
            1,
            16,
            12,
            c.info.key_sizes.clone(),
            c.info.offload || g.info.offload,
        ),
        imp,
        inners: vec![c.clone(), g],
    })
}

/// `rfc4106`, `rfc4543` (over a 12-byte-IV AEAD) and `rfc4309` (over a
/// 16-byte-IV one): an 8-byte explicit IV, a salt after the key.
fn rfc(t: Tmpl, arg: &str, src: Source) -> Result<Built, CryptoError> {
    let a = src.get(arg, Kind::Aead)?;
    let (iv, salt) = if t == Tmpl::Rfc4309 { (16, 3) } else { (12, 4) };
    if a.info.iv_size != iv || a.info.block_size != 1 || a.info.key_sizes.is_empty() {
        return Err(CryptoError::NotFound);
    }
    let imp = Imp::Aead(Arc::new(Rfc {
        inner: aead_of(&a)?,
        t,
    }));
    Ok(Built {
        info: info(
            format!("{}({})", t.outer(), a.info.name),
            format!("{}({})", t.outer(), a.info.driver),
            Kind::Aead,
            a.info.priority,
            1,
            a.info.out_size,
            8,
            a.info.key_sizes.iter().map(|k| k + salt).collect(),
            a.info.offload,
        ),
        imp,
        inners: vec![a.clone()],
    })
}

// ── Helpers ────────────────────────────────────────────────────────

fn xor(dst: &mut [u8], src: &[u8]) {
    dst.iter_mut().zip(src).for_each(|(a, b)| *a ^= b);
}

/// Add 1 to the big-endian counter `c` (Linux `crypto_inc`). Counters
/// are IV material, not secret.
fn inc_be(c: &mut [u8]) {
    for b in c.iter_mut().rev() {
        *b = b.wrapping_add(1);
        if *b != 0 {
            break;
        }
    }
}

/// Multiply by `x` in GF(2^128), polynomial `x^128 + x^7 + x^2 + x + 1`,
/// with bit `i` of `v` the coefficient of `x^i`. Masked, not branched.
fn mul_x(v: u128) -> u128 {
    (v << 1) ^ (0x87 & 0u128.wrapping_sub(v >> 127))
}

/// Blocks of keystream the CTR loops make per call of the block
/// function (a CPU cipher pipelines them).
const BATCH: usize = 16;

fn whole(data: &[u8], bs: usize) -> Result<(), CryptoError> {
    if data.len() % bs == 0 {
        Ok(())
    } else {
        Err(CryptoError::BadLength)
    }
}

// ── ecb / cbc / ctr / xctr ─────────────────────────────────────────

#[derive(Clone, Copy)]
enum Mode {
    Ecb,
    Cbc,
    Ctr,
    Xctr,
}

struct CipherMode {
    cipher: Arc<dyn CipherImpl>,
    bs: usize,
    mode: Mode,
}

impl CipherMode {
    fn iv_size(&self) -> usize {
        match self.mode {
            Mode::Ecb => 0,
            Mode::Cbc | Mode::Ctr | Mode::Xctr => self.bs,
        }
    }

    fn apply(
        &self,
        k: &dyn CipherKey,
        iv: &[u8],
        data: &mut [u8],
        dir: Dir,
    ) -> Result<(), CryptoError> {
        let bs = self.bs;
        if iv.len() != self.iv_size() {
            return Err(CryptoError::BadIv);
        }
        match (self.mode, dir) {
            (Mode::Ecb, Dir::Encrypt) => {
                whole(data, bs)?;
                k.encrypt(data);
            }
            (Mode::Ecb, Dir::Decrypt) => {
                whole(data, bs)?;
                k.decrypt(data);
            }
            (Mode::Cbc, Dir::Encrypt) => {
                whole(data, bs)?;
                let mut chain = Zeroizing::new(iv.to_vec());
                for b in data.chunks_exact_mut(bs) {
                    xor(b, &chain);
                    k.encrypt(b);
                    chain.copy_from_slice(b);
                }
            }
            (Mode::Cbc, Dir::Decrypt) => {
                whole(data, bs)?;
                // Every block at once, then each XORed with the
                // ciphertext block before it.
                let ct = data.to_vec();
                k.decrypt(data);
                for (i, b) in data.chunks_exact_mut(bs).enumerate() {
                    let prev = if i == 0 {
                        iv
                    } else {
                        &ct[(i - 1) * bs..i * bs]
                    };
                    xor(b, prev);
                }
            }
            (Mode::Ctr, _) => {
                let mut ctr = iv.to_vec();
                let mut ks = Zeroizing::new(vec![0u8; bs * BATCH]);
                for chunk in data.chunks_mut(bs * BATCH) {
                    let n = chunk.len().div_ceil(bs);
                    for blk in ks[..n * bs].chunks_exact_mut(bs) {
                        blk.copy_from_slice(&ctr);
                        inc_be(&mut ctr);
                    }
                    k.encrypt(&mut ks[..n * bs]);
                    xor(chunk, &ks);
                }
            }
            (Mode::Xctr, _) => {
                // Keystream block `i` (from 1) is `E(IV xor le128(i))`.
                let mut i = 1u128;
                let mut ks = Zeroizing::new(vec![0u8; 16 * BATCH]);
                for chunk in data.chunks_mut(16 * BATCH) {
                    let n = chunk.len().div_ceil(16);
                    for blk in ks[..n * 16].chunks_exact_mut(16) {
                        blk.copy_from_slice(iv);
                        xor(blk, &i.to_le_bytes());
                        i = i.wrapping_add(1);
                    }
                    k.encrypt(&mut ks[..n * 16]);
                    xor(chunk, &ks);
                }
            }
        }
        Ok(())
    }
}

impl SkcipherImpl for CipherMode {
    fn crypt(&self, key: &[u8], iv: &[u8], mut data: Vec<u8>, dir: Dir) -> CryptoFuture {
        let r = self
            .cipher
            .expand(key)
            .and_then(|k| self.apply(k.as_ref(), iv, &mut data, dir));
        ready(r.map(|()| data))
    }

    fn crypt_units(
        &self,
        key: &[u8],
        ivs: &[u8],
        unit: usize,
        data: &mut [u8],
        dir: Dir,
    ) -> Option<Result<(), CryptoError>> {
        let mut run = || {
            let k = self.cipher.expand(key)?;
            let iv_size = self.iv_size();
            for (i, chunk) in data.chunks_exact_mut(unit).enumerate() {
                let iv = ivs
                    .get(i * iv_size..(i + 1) * iv_size)
                    .ok_or(CryptoError::BadIv)?;
                self.apply(k.as_ref(), iv, chunk, dir)?;
            }
            Ok(())
        };
        Some(run())
    }
}

// ── cmac / xcbc / cbcmac ───────────────────────────────────────────

#[derive(Clone, Copy)]
enum Mac {
    Cmac,
    Xcbc,
    Cbcmac,
}

struct CipherMac {
    cipher: Arc<dyn CipherImpl>,
    bs: usize,
    mac: Mac,
}

/// Doubling in GF(2^64) / GF(2^128) as SP 800-38B §5.3 defines it: shift
/// the big-endian block left, reduce with `R_64 = 0x1b` or `R_128 =
/// 0x87` (masked by the carry, not branched on it).
pub(super) fn dbl(b: &[u8]) -> Zeroizing<Vec<u8>> {
    let rb = if b.len() == 16 { 0x87 } else { 0x1b };
    let mut out = Zeroizing::new(vec![0u8; b.len()]);
    for i in 0..b.len() {
        let next = b.get(i + 1).map_or(0, |n| n >> 7);
        out[i] = (b[i] << 1) | next;
    }
    let last = out.len() - 1;
    out[last] ^= rb & 0u8.wrapping_sub(b[0] >> 7);
    out
}

/// The CBC-MAC core of CMAC and XCBC (SP 800-38B §6.2, RFC 3566 §4):
/// every block but the last chained through `k`; the last XORed with
/// `k_full` when whole, else padded with `0x80 0…` and XORed with
/// `k_part`.
fn cmac_core(k: &dyn CipherKey, bs: usize, k_full: &[u8], k_part: &[u8], data: &[u8]) -> Vec<u8> {
    let mut x = Zeroizing::new(vec![0u8; bs]);
    let n = data.len().div_ceil(bs).max(1);
    for blk in data.chunks(bs).take(n - 1) {
        xor(&mut x, blk);
        k.encrypt(&mut x);
    }
    let tail = &data[(n - 1) * bs..];
    let mut last = Zeroizing::new(vec![0u8; bs]);
    last[..tail.len()].copy_from_slice(tail);
    let whiten = if tail.len() == bs {
        k_full
    } else {
        last[tail.len()] = 0x80;
        k_part
    };
    xor(&mut x, &last);
    xor(&mut x, whiten);
    k.encrypt(&mut x);
    x.to_vec()
}

impl CipherMac {
    fn mac(&self, key: &[u8], data: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let bs = self.bs;
        let k = self.cipher.expand(key)?;
        Ok(match self.mac {
            Mac::Cbcmac => {
                // Zero IV; a partial last block zero-padded; nothing at
                // all gives the zero block (Linux `cbcmac`).
                let mut x = Zeroizing::new(vec![0u8; bs]);
                for blk in data.chunks(bs) {
                    xor(&mut x, blk);
                    k.encrypt(&mut x);
                }
                x.to_vec()
            }
            Mac::Cmac => {
                let mut l = Zeroizing::new(vec![0u8; bs]);
                k.encrypt(&mut l);
                let k1 = dbl(&l);
                let k2 = dbl(&k1);
                cmac_core(k.as_ref(), bs, &k1, &k2, data)
            }
            Mac::Xcbc => {
                // K1 = E(K, 0x01…) keys the chain; K2 = E(K, 0x02…) and
                // K3 = E(K, 0x03…) whiten the last block.
                let mut ks = Zeroizing::new([[1u8; 16], [2u8; 16], [3u8; 16]].concat());
                k.encrypt(&mut ks);
                let chain = self.cipher.expand(&ks[..16])?;
                cmac_core(chain.as_ref(), 16, &ks[16..32], &ks[32..], data)
            }
        })
    }
}

impl HashImpl for CipherMac {
    fn digest(&self, key: &[u8], data: Vec<u8>) -> CryptoFuture {
        ready(self.mac(key, &data))
    }
}

// ── cts ────────────────────────────────────────────────────────────

/// CBC with ciphertext stealing in Linux's CS3 form, over a `cbc(...)`
/// skcipher: at least one block; one block is plain CBC; otherwise the
/// last two ciphertext blocks are swapped and the final one truncated
/// to the length of the input's tail.
struct Cts {
    cbc: Arc<dyn SkcipherImpl>,
    bs: usize,
}

async fn cts_crypt(
    cbc: Arc<dyn SkcipherImpl>,
    bs: usize,
    key: &[u8],
    iv: &[u8],
    mut data: Vec<u8>,
    dir: Dir,
) -> Result<Vec<u8>, CryptoError> {
    let n = data.len();
    if n < bs {
        return Err(CryptoError::BadLength);
    }
    if n == bs {
        return cbc.crypt(key, iv, data, dir).await;
    }
    let d = match n % bs {
        0 => bs,
        r => r,
    };
    // Bytes before the last two blocks.
    let head = n - d - bs;
    match dir {
        Dir::Encrypt => {
            // C_1 … C_{n-1} by CBC, then C_n = E(pad(P_n) ^ C_{n-1}),
            // which is CBC of one block under the IV C_{n-1}.
            let mut last = Zeroizing::new(vec![0u8; bs]);
            last[..d].copy_from_slice(&data[head + bs..]);
            data.truncate(head + bs);
            let mut out = cbc.crypt(key, iv, data, Dir::Encrypt).await?;
            if out.len() != head + bs {
                return Err(CryptoError::Hardware);
            }
            let prev = out[head..].to_vec();
            let cn = cbc.crypt(key, &prev, last.to_vec(), Dir::Encrypt).await?;
            if cn.len() != bs {
                return Err(CryptoError::Hardware);
            }
            out.truncate(head);
            out.extend_from_slice(&cn);
            out.extend_from_slice(&prev[..d]);
            Ok(out)
        }
        Dir::Decrypt => {
            // Input: … ‖ C_n ‖ the first d bytes of C_{n-1}. Decrypting
            // C_n gives pad(P_n) ^ C_{n-1}, whose bytes past d are those
            // of C_{n-1}.
            let cn = data[head..head + bs].to_vec();
            let z = Zeroizing::new(cbc.crypt(key, &vec![0u8; bs], cn, Dir::Decrypt).await?);
            if z.len() != bs {
                return Err(CryptoError::Hardware);
            }
            let mut prev = vec![0u8; bs];
            prev[..d].copy_from_slice(&data[head + bs..]);
            prev[d..].copy_from_slice(&z[d..]);
            let mut tail = Zeroizing::new(z[..d].to_vec());
            xor(&mut tail, &prev);
            data.truncate(head);
            data.extend_from_slice(&prev);
            let mut out = cbc.crypt(key, iv, data, Dir::Decrypt).await?;
            if out.len() != head + bs {
                return Err(CryptoError::Hardware);
            }
            out.extend_from_slice(&tail);
            Ok(out)
        }
    }
}

impl SkcipherImpl for Cts {
    fn crypt(&self, key: &[u8], iv: &[u8], data: Vec<u8>, dir: Dir) -> CryptoFuture {
        let (cbc, bs) = (self.cbc.clone(), self.bs);
        let key = Zeroizing::new(key.to_vec());
        let iv = iv.to_vec();
        Box::pin(async move { cts_crypt(cbc, bs, &key, &iv, data, dir).await })
    }
}

// ── xts ────────────────────────────────────────────────────────────

/// XTS (IEEE 1619, SP 800-38E) over an `ecb(...)` skcipher and the
/// tweak cipher: `T = E_K2(IV)`, block `j` is `E_K1(P_j ^ T_j) ^ T_j`
/// with `T_{j+1} = T_j · α` (little-endian), and a partial last block
/// steals from the one before it.
struct Xts {
    ecb: Arc<dyn SkcipherImpl>,
    tweak: Arc<dyn CipherImpl>,
}

async fn xts_crypt(
    ecb: Arc<dyn SkcipherImpl>,
    tweak: Arc<dyn CipherImpl>,
    key: &[u8],
    iv: &[u8],
    data: Vec<u8>,
    dir: Dir,
) -> Result<Vec<u8>, CryptoError> {
    let n = data.len();
    if n < 16 {
        return Err(CryptoError::BadLength);
    }
    if key.len() % 2 != 0 {
        return Err(CryptoError::BadKey);
    }
    if iv.len() != 16 {
        return Err(CryptoError::BadIv);
    }
    let (k1, k2) = key.split_at(key.len() / 2);
    let mut t = Zeroizing::new([0u8; 16]);
    t.copy_from_slice(iv);
    tweak.expand(k2)?.encrypt(&mut t[..]);
    let (m, r) = (n / 16, n % 16);
    // T_0 … T_{m-1}, and T_m when a partial block follows.
    let count = if r == 0 { m } else { m + 1 };
    let mut tw = Zeroizing::new(vec![0u8; 16 * count]);
    let mut cur = u128::from_le_bytes(*t);
    for blk in tw.chunks_exact_mut(16) {
        blk.copy_from_slice(&cur.to_le_bytes());
        cur = mul_x(cur);
    }
    let full = m * 16;
    if r == 0 {
        let mut buf = data;
        xor(&mut buf, &tw);
        let mut out = ecb.crypt(k1, &[], buf, dir).await?;
        if out.len() != n {
            return Err(CryptoError::Hardware);
        }
        xor(&mut out, &tw);
        return Ok(out);
    }
    // Stealing. Encrypting, the last whole block runs under T_{m-1} and
    // the stolen block under T_m; decrypting, the other way round.
    let mut first = Zeroizing::new(tw[..full].to_vec());
    let (steal_t, last_t) = (&tw[full - 16..full], &tw[full..]);
    let (pass1_last, pass2) = match dir {
        Dir::Encrypt => (steal_t, last_t),
        Dir::Decrypt => (last_t, steal_t),
    };
    first[full - 16..].copy_from_slice(pass1_last);
    let mut head = Zeroizing::new(data[..full].to_vec());
    xor(&mut head, &first);
    let mut out = ecb.crypt(k1, &[], head.to_vec(), dir).await?;
    if out.len() != full {
        return Err(CryptoError::Hardware);
    }
    xor(&mut out, &first);
    // CC (encrypting) or PP (decrypting): its first r bytes are the
    // output's tail, the rest fills the stolen block.
    let cc = Zeroizing::new(out[full - 16..].to_vec());
    let mut pp = Zeroizing::new([0u8; 16]);
    pp[..r].copy_from_slice(&data[full..]);
    pp[r..].copy_from_slice(&cc[r..]);
    xor(&mut pp[..], pass2);
    let mut last = ecb.crypt(k1, &[], pp.to_vec(), dir).await?;
    if last.len() != 16 {
        return Err(CryptoError::Hardware);
    }
    xor(&mut last, pass2);
    out.truncate(full - 16);
    out.extend_from_slice(&last);
    out.extend_from_slice(&cc[..r]);
    Ok(out)
}

impl SkcipherImpl for Xts {
    fn crypt(&self, key: &[u8], iv: &[u8], data: Vec<u8>, dir: Dir) -> CryptoFuture {
        let (ecb, tweak) = (self.ecb.clone(), self.tweak.clone());
        let key = Zeroizing::new(key.to_vec());
        let iv = iv.to_vec();
        Box::pin(async move { xts_crypt(ecb, tweak, &key, &iv, data, dir).await })
    }
}

// ── lrw ────────────────────────────────────────────────────────────

/// LRW (IEEE P1619 draft; Linux `lrw.c`) over an `ecb(...)` skcipher:
/// the key is the cipher key followed by the 16-byte tweak key `K2`;
/// block `j` of a request with IV `I` is `E(P_j ^ T_j) ^ T_j` with
/// `T_j = K2 ⊗ (I + j)` in GF(2^128) (big-endian, bit `i` the
/// coefficient of `x^i`). Whole blocks only.
struct Lrw {
    ecb: Arc<dyn SkcipherImpl>,
}

/// The tweaks of `blocks` blocks from index `i0`. `(I + 1) ^ I` is
/// `2^(k+1) - 1` with `k` the trailing ones of `I`, so `T_{j+1} = T_j ^
/// K2 ⊗ (x^0 + … + x^k)`, from a table of those sums (Linux's
/// `mulinc`); `k` comes from the public index, `K2` only enters masked.
fn lrw_tweaks(k2: &[u8], i0: u128, blocks: usize) -> Zeroizing<Vec<u8>> {
    let mut k = [0u8; 16];
    k.copy_from_slice(k2);
    let mut pw = Zeroizing::new(u128::from_be_bytes(k));
    k.fill(0);
    let mut sums = Zeroizing::new([0u128; 128]);
    let mut t = Zeroizing::new(0u128);
    let mut acc = Zeroizing::new(0u128);
    for (bit, sum) in sums.iter_mut().enumerate() {
        *acc ^= *pw;
        *sum = *acc;
        *t ^= *pw & 0u128.wrapping_sub((i0 >> bit) & 1);
        *pw = mul_x(*pw);
    }
    let mut out = Zeroizing::new(vec![0u8; 16 * blocks]);
    let mut idx = i0;
    for blk in out.chunks_exact_mut(16) {
        blk.copy_from_slice(&t.to_be_bytes());
        let step = (idx.trailing_ones() as usize).min(127);
        *t ^= sums[step];
        idx = idx.wrapping_add(1);
    }
    out
}

impl SkcipherImpl for Lrw {
    fn crypt(&self, key: &[u8], iv: &[u8], data: Vec<u8>, dir: Dir) -> CryptoFuture {
        let ecb = self.ecb.clone();
        let key = Zeroizing::new(key.to_vec());
        let iv = iv.to_vec();
        Box::pin(async move {
            if data.len() % 16 != 0 {
                return Err(CryptoError::BadLength);
            }
            let split = key.len().checked_sub(16).ok_or(CryptoError::BadKey)?;
            let i0 = u128::from_be_bytes(iv.try_into().map_err(|_| CryptoError::BadIv)?);
            if data.is_empty() {
                return Ok(data);
            }
            let tw = lrw_tweaks(&key[split..], i0, data.len() / 16);
            let mut buf = data;
            xor(&mut buf, &tw);
            let mut out = ecb.crypt(&key[..split], &[], buf, dir).await?;
            if out.len() != tw.len() {
                return Err(CryptoError::Hardware);
            }
            xor(&mut out, &tw);
            Ok(out)
        })
    }
}

// ── essiv ──────────────────────────────────────────────────────────

/// ESSIV (`crypto/essiv.c`): the request IV is first encrypted under
/// the cipher keyed with `hash(key)`.
struct Essiv {
    inner: Arc<dyn SkcipherImpl>,
    hash: Arc<dyn HashImpl>,
    cipher: Arc<dyn CipherImpl>,
}

impl SkcipherImpl for Essiv {
    fn crypt(&self, key: &[u8], iv: &[u8], data: Vec<u8>, dir: Dir) -> CryptoFuture {
        let (inner, hash, cipher) = (self.inner.clone(), self.hash.clone(), self.cipher.clone());
        let key = Zeroizing::new(key.to_vec());
        let iv = iv.to_vec();
        Box::pin(async move {
            let salt = Zeroizing::new(hash.digest(&[], key.to_vec()).await?);
            let mut iv2 = Zeroizing::new(iv);
            cipher.expand(&salt)?.encrypt(&mut iv2);
            inner.crypt(&key, &iv2, data, dir).await
        })
    }
}

// ── gcm_base ───────────────────────────────────────────────────────

/// SP 800-38D §5.2.1.1 bound on the plaintext (2^39 - 256 bits), as
/// the generic `gcm(aes)` enforces it.
const GCM_MAX_TEXT: u64 = (1 << 36) - 32;

/// GCM over a CTR skcipher and GHASH (Linux `gcm_base`): `H` is the
/// keystream for the zero counter block; one CTR pass from `J0 = IV ‖
/// 0^31 ‖ 1` over a zero block and the text gives `E(K, J0)` and the
/// GCTR output (inc32 and the 128-bit increment agree below 2^32
/// blocks); the tag is `GHASH_H(A ‖ C ‖ lengths) ^ E(K, J0)`.
struct Gcm {
    ctr: Arc<dyn SkcipherImpl>,
    ghash: Arc<dyn HashImpl>,
}

fn pad16(v: &mut Vec<u8>) {
    v.resize(v.len().div_ceil(16) * 16, 0);
}

async fn gcm_s(
    ghash: &Arc<dyn HashImpl>,
    h: &[u8],
    aad: &[u8],
    ct: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let mut m = Vec::with_capacity(aad.len() + ct.len() + 48);
    m.extend_from_slice(aad);
    pad16(&mut m);
    m.extend_from_slice(ct);
    pad16(&mut m);
    m.extend_from_slice(&(aad.len() as u64 * 8).to_be_bytes());
    m.extend_from_slice(&(ct.len() as u64 * 8).to_be_bytes());
    let s = Zeroizing::new(ghash.digest(h, m).await?);
    if s.len() != 16 {
        return Err(CryptoError::Hardware);
    }
    Ok(s)
}

#[allow(clippy::too_many_arguments)]
async fn gcm_crypt(
    ctr: Arc<dyn SkcipherImpl>,
    ghash: Arc<dyn HashImpl>,
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    data: Vec<u8>,
    tag_len: usize,
    dir: Dir,
) -> Result<Vec<u8>, CryptoError> {
    let body = match dir {
        Dir::Encrypt => data.len(),
        Dir::Decrypt => data
            .len()
            .checked_sub(tag_len)
            .ok_or(CryptoError::BadLength)?,
    };
    if nonce.len() != 12 {
        return Err(CryptoError::BadIv);
    }
    if body as u64 > GCM_MAX_TEXT {
        return Err(CryptoError::BadLength);
    }
    let h = Zeroizing::new(
        ctr.crypt(key, &[0u8; 16], vec![0u8; 16], Dir::Encrypt)
            .await?,
    );
    if h.len() != 16 {
        return Err(CryptoError::Hardware);
    }
    let mut j0 = [0u8; 16];
    j0[..12].copy_from_slice(nonce);
    j0[15] = 1;
    let mut buf = vec![0u8; 16];
    buf.extend_from_slice(&data[..body]);
    match dir {
        Dir::Encrypt => {
            let out = Zeroizing::new(ctr.crypt(key, &j0, buf, Dir::Encrypt).await?);
            if out.len() != 16 + body {
                return Err(CryptoError::Hardware);
            }
            let mut tag = gcm_s(&ghash, &h, aad, &out[16..]).await?;
            xor(&mut tag, &out[..16]);
            let mut res = out[16..].to_vec();
            res.extend_from_slice(&tag[..tag_len]);
            Ok(res)
        }
        Dir::Decrypt => {
            let mut tag = gcm_s(&ghash, &h, aad, &data[..body]).await?;
            let out = Zeroizing::new(ctr.crypt(key, &j0, buf, Dir::Encrypt).await?);
            if out.len() != 16 + body {
                return Err(CryptoError::Hardware);
            }
            xor(&mut tag, &out[..16]);
            if !bool::from(tag[..tag_len].ct_eq(&data[body..])) {
                return Err(CryptoError::Auth);
            }
            Ok(out[16..].to_vec())
        }
    }
}

impl AeadImpl for Gcm {
    fn tag_ok(&self, tag_len: usize) -> bool {
        // `crypto_gcm_setauthsize`.
        matches!(tag_len, 4 | 8 | 12..=16)
    }

    fn crypt(
        &self,
        key: &[u8],
        nonce: &[u8],
        aad: Vec<u8>,
        data: Vec<u8>,
        tag_len: usize,
        dir: Dir,
    ) -> CryptoFuture {
        if !self.tag_ok(tag_len) {
            return ready(Err(CryptoError::BadLength));
        }
        let (ctr, ghash) = (self.ctr.clone(), self.ghash.clone());
        let key = Zeroizing::new(key.to_vec());
        let nonce = nonce.to_vec();
        Box::pin(async move { gcm_crypt(ctr, ghash, &key, &nonce, &aad, data, tag_len, dir).await })
    }
}

// ── ccm_base ───────────────────────────────────────────────────────

/// CCM over a CTR skcipher and CBC-MAC (Linux `ccm_base`), with Linux's
/// 16-byte IV (`iv[0] = L - 1`, 1..=7; the counter field ignored): the
/// MAC is CBC-MAC over `B0 ‖ encoded AAD ‖ pad ‖ P ‖ pad`, and one CTR
/// pass from `A_0` over `T ‖ P` gives the tag (`T ^ S_0`) and the
/// ciphertext.
struct Ccm {
    ctr: Arc<dyn SkcipherImpl>,
    mac: Arc<dyn HashImpl>,
}

/// `B0 ‖ [encoded AAD length ‖ AAD ‖ pad] ‖ msg` (SP 800-38C A.2), the
/// CBC-MAC input; CBC-MAC pads the message's last block.
fn ccm_mac_input(ctr0: &[u8; 16], l: usize, aad: &[u8], msg: &[u8], tag_len: usize) -> Vec<u8> {
    let mut b = Vec::with_capacity(32 + aad.len() + msg.len() + 16);
    b.extend_from_slice(ctr0);
    b[0] |= (u8::from(!aad.is_empty()) << 6) | (((tag_len as u8 - 2) / 2) << 3);
    b[16 - l..16].copy_from_slice(&(msg.len() as u64).to_be_bytes()[8 - l..]);
    if !aad.is_empty() {
        let a = aad.len() as u64;
        if a < 0xff00 {
            b.extend_from_slice(&(a as u16).to_be_bytes());
        } else if a <= u64::from(u32::MAX) {
            b.extend_from_slice(&[0xff, 0xfe]);
            b.extend_from_slice(&(a as u32).to_be_bytes());
        } else {
            b.extend_from_slice(&[0xff, 0xff]);
            b.extend_from_slice(&a.to_be_bytes());
        }
        b.extend_from_slice(aad);
        pad16(&mut b);
    }
    b.extend_from_slice(msg);
    b
}

#[allow(clippy::too_many_arguments)]
async fn ccm_crypt(
    ctr: Arc<dyn SkcipherImpl>,
    mac: Arc<dyn HashImpl>,
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    data: Vec<u8>,
    tag_len: usize,
    dir: Dir,
) -> Result<Vec<u8>, CryptoError> {
    let mut ctr0 = [0u8; 16];
    ctr0.copy_from_slice(nonce.get(..16).ok_or(CryptoError::BadIv)?);
    if !(1..=7).contains(&ctr0[0]) {
        return Err(CryptoError::BadIv);
    }
    let l = usize::from(ctr0[0]) + 1;
    ctr0[16 - l..].fill(0);
    let body = match dir {
        Dir::Encrypt => data.len(),
        Dir::Decrypt => data
            .len()
            .checked_sub(tag_len)
            .ok_or(CryptoError::BadLength)?,
    };
    if l < 8 && (body as u64) >> (8 * l) != 0 {
        return Err(CryptoError::BadLength);
    }
    match dir {
        Dir::Encrypt => {
            let t = mac
                .digest(key, ccm_mac_input(&ctr0, l, aad, &data, tag_len))
                .await?;
            if t.len() != 16 {
                return Err(CryptoError::Hardware);
            }
            let mut buf = Zeroizing::new(t);
            buf.extend_from_slice(&data);
            let out = ctr.crypt(key, &ctr0, buf.to_vec(), Dir::Encrypt).await?;
            if out.len() != 16 + body {
                return Err(CryptoError::Hardware);
            }
            let mut res = out[16..].to_vec();
            res.extend_from_slice(&out[..tag_len]);
            Ok(res)
        }
        Dir::Decrypt => {
            let mut buf = vec![0u8; 16];
            buf.extend_from_slice(&data[..body]);
            let out = Zeroizing::new(ctr.crypt(key, &ctr0, buf, Dir::Encrypt).await?);
            if out.len() != 16 + body {
                return Err(CryptoError::Hardware);
            }
            let t = mac
                .digest(key, ccm_mac_input(&ctr0, l, aad, &out[16..], tag_len))
                .await?;
            if t.len() != 16 {
                return Err(CryptoError::Hardware);
            }
            let mut want = Zeroizing::new(t);
            xor(&mut want, &out[..16]);
            if !bool::from(want[..tag_len].ct_eq(&data[body..])) {
                return Err(CryptoError::Auth);
            }
            Ok(out[16..].to_vec())
        }
    }
}

impl AeadImpl for Ccm {
    fn tag_ok(&self, tag_len: usize) -> bool {
        // `crypto_ccm_setauthsize`: 4..=16, even.
        matches!(tag_len, 4 | 6 | 8 | 10 | 12 | 14 | 16)
    }

    fn crypt(
        &self,
        key: &[u8],
        nonce: &[u8],
        aad: Vec<u8>,
        data: Vec<u8>,
        tag_len: usize,
        dir: Dir,
    ) -> CryptoFuture {
        if !self.tag_ok(tag_len) {
            return ready(Err(CryptoError::BadLength));
        }
        let (ctr, mac) = (self.ctr.clone(), self.mac.clone());
        let key = Zeroizing::new(key.to_vec());
        let nonce = nonce.to_vec();
        Box::pin(async move { ccm_crypt(ctr, mac, &key, &nonce, &aad, data, tag_len, dir).await })
    }
}

// ── rfc4106 / rfc4543 / rfc4309 ────────────────────────────────────

/// The IPsec ESP forms (RFC 4106, RFC 4543, RFC 4309): the key carries a
/// salt (4 bytes; 3 for CCM) after the inner key, the request IV is the
/// 8-byte explicit IV, the inner nonce `salt ‖ IV` (for CCM Linux's
/// 16-byte form `3 ‖ salt ‖ IV ‖ 0^4`). As everywhere in NARF the `aad`
/// argument excludes the IV. RFC 4543 encrypts nothing: its 16-byte tag
/// authenticates `AAD ‖ IV ‖ payload`.
struct Rfc {
    inner: Arc<dyn AeadImpl>,
    t: Tmpl,
}

impl AeadImpl for Rfc {
    fn tag_ok(&self, tag_len: usize) -> bool {
        let ok = match self.t {
            Tmpl::Rfc4543 => tag_len == 16,
            _ => matches!(tag_len, 8 | 12 | 16),
        };
        ok && self.inner.tag_ok(tag_len)
    }

    fn crypt(
        &self,
        key: &[u8],
        nonce: &[u8],
        aad: Vec<u8>,
        data: Vec<u8>,
        tag_len: usize,
        dir: Dir,
    ) -> CryptoFuture {
        if !self.tag_ok(tag_len) {
            return ready(Err(CryptoError::BadLength));
        }
        let salt_len = if self.t == Tmpl::Rfc4309 { 3 } else { 4 };
        let Some(split) = key.len().checked_sub(salt_len) else {
            return ready(Err(CryptoError::BadKey));
        };
        let Some(iv) = nonce.get(..8) else {
            return ready(Err(CryptoError::BadIv));
        };
        let (k, salt) = key.split_at(split);
        match self.t {
            Tmpl::Rfc4309 => {
                let mut n = [0u8; 16];
                n[0] = 3;
                n[1..4].copy_from_slice(salt);
                n[4..12].copy_from_slice(iv);
                self.inner.crypt(k, &n, aad, data, tag_len, dir)
            }
            Tmpl::Rfc4106 => {
                let mut n = [0u8; 12];
                n[..4].copy_from_slice(salt);
                n[4..].copy_from_slice(iv);
                self.inner.crypt(k, &n, aad, data, tag_len, dir)
            }
            _ => {
                let mut n = [0u8; 12];
                n[..4].copy_from_slice(salt);
                n[4..].copy_from_slice(iv);
                let inner = self.inner.clone();
                let k = Zeroizing::new(k.to_vec());
                let iv = iv.to_vec();
                Box::pin(async move {
                    let mut data = data;
                    let body = match dir {
                        Dir::Encrypt => data.len(),
                        Dir::Decrypt => data.len().checked_sub(16).ok_or(CryptoError::BadLength)?,
                    };
                    let mut ad = aad;
                    ad.extend_from_slice(&iv);
                    ad.extend_from_slice(&data[..body]);
                    match dir {
                        Dir::Encrypt => {
                            let tag = inner.crypt(&k, &n, ad, Vec::new(), 16, dir).await?;
                            if tag.len() != 16 {
                                return Err(CryptoError::Hardware);
                            }
                            data.extend_from_slice(&tag);
                        }
                        Dir::Decrypt => {
                            let tag = data.split_off(body);
                            let rest = inner.crypt(&k, &n, ad, tag, 16, dir).await?;
                            if !rest.is_empty() {
                                return Err(CryptoError::Hardware);
                            }
                        }
                    }
                    Ok(data)
                })
            }
        }
    }
}
