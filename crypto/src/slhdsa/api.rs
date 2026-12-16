// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): none (Linux has no SLH-DSA);
// registration follows crypto/algapi.c and crypto/testmgr.c, and the
// on-demand path stands in for crypto/api.c's crypto_larval_lookup()
// loading a module through request_module().
// Linux kernel credits: see LICENSES.md.

//! SLH-DSA in the crypto API ([`crate::api::Kind::Sig`]): the twelve
//! FIPS 205 sets as `slhdsa-sha2-128s` … `slhdsa-shake-256f`, pure
//! SLH-DSA with a context string (HashSLH-DSA is the module API,
//! [`super::hash_sign`]).
//!
//! - Private key: the FIPS 205 `SK.seed ‖ SK.prf ‖ PK.seed ‖ PK.root`
//!   (`4n` bytes), or the three seeds alone (`3n`), from which
//!   `PK.root` is computed (one XMSS tree: cheap for the `f` sets, about
//!   3·10⁵ hashes for the `s` sets).
//! - Public key `PK.seed ‖ PK.root` (`2n`); `rnd` empty signs
//!   deterministically, `n` bytes hedge.
//!
//! The sets are registered on first lookup rather than with the rest of
//! the generic set: their self-tests cost a signature each (about 10⁵
//! hashes for an `f` set; an `s` set checks key generation only), which
//! boot need not pay for algorithms nothing asks for.

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use zeroize::Zeroizing;

use super::params::{self, Params};
use crate::api::testmgr::SigVector;
use crate::api::{ready, AlgInfo, CryptoError, CryptoFuture, Imp, Kind, SigImpl, PRIORITY_GENERIC};

struct SlhDsa(Params);

impl SlhDsa {
    /// The `4n`-byte FIPS 205 private key for `sk` (`3n` or `4n` bytes).
    fn full_key(&self, sk: &[u8]) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        let n = self.0.n;
        if sk.len() == 4 * n {
            return Ok(Zeroizing::new(sk.to_vec()));
        }
        if sk.len() != 3 * n {
            return Err(CryptoError::BadKey);
        }
        super::keygen_internal(&self.0, &sk[..n], &sk[n..2 * n], &sk[2 * n..])
            .map(|(sk, _)| sk)
            .map_err(|_| CryptoError::BadKey)
    }
}

impl SigImpl for SlhDsa {
    fn public_key(&self, sk: &[u8]) -> CryptoFuture {
        let n = self.0.n;
        ready(self.full_key(sk).map(|sk| sk[2 * n..].to_vec()))
    }

    fn sign(&self, sk: &[u8], msg: Vec<u8>, ctx: &[u8], rnd: &[u8]) -> CryptoFuture {
        if ctx.len() > 255 || !(rnd.is_empty() || rnd.len() == self.0.n) {
            return ready(Err(CryptoError::BadLength));
        }
        let sk = match self.full_key(sk) {
            Ok(sk) => sk,
            Err(e) => return ready(Err(e)),
        };
        let rnd = (!rnd.is_empty()).then_some(rnd);
        ready(super::sign(&self.0, &msg, ctx, &sk, rnd).map_err(|_| CryptoError::BadKey))
    }

    fn verify(&self, pk: &[u8], msg: Vec<u8>, ctx: &[u8], sig: Vec<u8>) -> CryptoFuture {
        if ctx.len() > 255 {
            return ready(Err(CryptoError::BadLength));
        }
        if pk.len() != self.0.pk_len() {
            return ready(Err(CryptoError::BadKey));
        }
        ready(if super::verify(&self.0, &msg, ctx, &sig, pk) {
            Ok(Vec::new())
        } else {
            Err(CryptoError::Auth)
        })
    }

    fn rnd_len(&self) -> usize {
        self.0.n
    }
}

// Known answers from the NIST ACVP-Server SLH-DSA-keyGen-FIPS205 and
// SLH-DSA-sigGen-FIPS205 internalProjection.json files (revision
// c719d09ba78c58c8a2083f0967c23fafb2e088bc; see
// crypto/src/slhdsa/testdata/acvp-subset.txt): every set checks key
// generation from the three seeds (the first keyGen test of the set);
// the fast sets also sign deterministically (pure interface, the
// sigGen test with the shortest message and context), the signature
// given as its SHA3-256 digest.
// SLH-DSA-SHA2-128s.
static SHA2_128S: &[SigVector] = &[SigVector {
    sk: "1010a04fbdbbe331ef54e52b4e58bcb00a7334ac5998af386cd155d989d6246c\
             50db57e8f03f02b7c670e4611f07c8cf",
    pk: "50db57e8f03f02b7c670e4611f07c8cf3c91e93cd3e8586312337465d64b2056",
    msg: "",
    ctx: "",
    rnd: "",
    sig: "",
}];
// SLH-DSA-SHAKE-128s.
static SHAKE_128S: &[SigVector] = &[SigVector {
    sk: "c13b555bad20c172b8702e3089583b24be3132e870df144768c86f9cf7c03005\
             54196874e067b61054299203378df038",
    pk: "54196874e067b61054299203378df038c4745d9ca27f6a09ca30b1e66f77c406",
    msg: "",
    ctx: "",
    rnd: "",
    sig: "",
}];
// SLH-DSA-SHA2-128f.
static SHA2_128F: &[SigVector] = &[
    SigVector {
        sk: "e5a7e79dc46b94bde6cbffc93ecad53c2598a43798e5e2b37ce6554ee2e0b94a\
             0fe9f62e3bfe273ba8e205bf8b4d8e24",
        pk: "0fe9f62e3bfe273ba8e205bf8b4d8e2487bdf348ee063567c9e4f05fbd7bd7a6",
        msg: "",
        ctx: "",
        rnd: "",
        sig: "",
    },
    SigVector {
        sk: "752364b11c55174659b4f7fb2ddc81df0365d75a7cc3291a18481e1acf6435c6\
             cd5fe6e49fc41d8235a6afec23aa4ef68ff25fd2b175c845d1c119e4a114927d",
        pk: "cd5fe6e49fc41d8235a6afec23aa4ef68ff25fd2b175c845d1c119e4a114927d",
        msg: "b2",
        ctx: "c775c2f94d6eb8224be18e524116740943105ee4ed109bd8ce24907dd4a9d184\
              4a92bfce30a7b0eeb0ffec44426eb6e0f7dd99a843bdbb8744f3a1fe5d692137\
              26d0c0f8f76ce7dcb9a2a2a897dfcc7022ede7f5e1f7550b8ab63b17846a9053\
              a884240fded9ceded37aa098c8453d7f0b2668eebcc9bb4bdf9fd1c64bba5759\
              3a6aeed55fd7978bdca3bf9c4335aa5c7c86d2dcc4cbbd975984e77564aa8292\
              17e3cd73a2ba06dd022cba7a6015cfc6153570ce4c6e3d08de909065b599b896\
              1e1fb212fbc091ed541e4a01d49c27eaea9c0f1c41a1b2c9f6c93433a85afc4d\
              2e8e178800ba632552b16fff3734d212c439c0b1e6e62435a8",
        rnd: "",
        sig: "sha3-256:623fecd3e964c2acc214ddc27cbeb355f05ba0276ddd2445bcc322326f3e82a6",
    },
];
// SLH-DSA-SHAKE-128f.
static SHAKE_128F: &[SigVector] = &[
    SigVector {
        sk: "f90d489f34b126b49fa16c118464c33a59bb92c38104a17ec8a779a284f1c881\
             4da13165d75c1ab54de5ef827cd52e57",
        pk: "4da13165d75c1ab54de5ef827cd52e57e638b304afe165140d9fd0934b110563",
        msg: "",
        ctx: "",
        rnd: "",
        sig: "",
    },
    SigVector {
        sk: "8d53072d85564b96e50ddaa51b5c7cf04157a415f203fd3e96e05d488d1bb87f\
             87e6f2ad19827a9d36adbd08fc69e0b2e5eb4dd21e4c15eefa4ee6bbef1cf1d6",
        pk: "87e6f2ad19827a9d36adbd08fc69e0b2e5eb4dd21e4c15eefa4ee6bbef1cf1d6",
        msg: "7e",
        ctx: "f0ccde371c634cb5b78778b17c44fc163cdb63f12c797705041d31a57050f2cb\
              d536ee6f60134c32a50911f4d4e13321c421435cfcfaa8df3c3e4a6995f1bfc8\
              7b4c93b065c0387f375fecd558b3444e86c79630186e1769e653309992849291\
              de69a71830bae85a515bca14638e336cd8dded27829e322365c36a4d1b8adb02\
              7450638b1f1c2b73ef19ce4b917c2c50a14b236e8606e142f5c6345b2dd77420\
              a75c9190ded4b7fb4b732e64e028e99a1f98258faa825e05e04160d61776e71d\
              7daf737b174ce8c6dbcdf0e50bc284569d4cd215f4f2d01ad7a8dcc69b92c93b\
              59392665",
        rnd: "",
        sig: "sha3-256:97381d47665dd0a650f42f86fc4717ba2a62b360a6c3b800a8715e1a8180d6ff",
    },
];
// SLH-DSA-SHA2-192s.
static SHA2_192S: &[SigVector] = &[SigVector {
    sk: "d08bb6f89d7de5cd278a63db307e7b1e03b451581f4c96d2fc2a0a9952b69f67\
             b0d6f36f9ffb7b187b5950b1a717c96cdab8eb6860170221ce520c3a8eb37b0b\
             1c5a2dc4af309f50",
    pk: "dab8eb6860170221ce520c3a8eb37b0b1c5a2dc4af309f50895b8a319ca3fa02\
             6cd4d8a1f17f91746c32f85522bcba51",
    msg: "",
    ctx: "",
    rnd: "",
    sig: "",
}];
// SLH-DSA-SHAKE-192s.
static SHAKE_192S: &[SigVector] = &[SigVector {
    sk: "4714a7bfa4ddbcf724a11b7cd6006b664b9e9f533a487115e5f3a9ea93b669d9\
             1175fcb484f614893b5e8ac276aa9a76fb6f1c24674cc50cdb8827f5b9c4005c\
             6ef76358d2d8e1b8",
    pk: "fb6f1c24674cc50cdb8827f5b9c4005c6ef76358d2d8e1b89c153106848c16a7\
             b9b207b4ebac125da62f1bad86be5908",
    msg: "",
    ctx: "",
    rnd: "",
    sig: "",
}];
// SLH-DSA-SHA2-192f.
static SHA2_192F: &[SigVector] = &[
    SigVector {
        sk: "b27ae7a63b7a295414c67ed07a71de294ca8b787ab3e7296faef2a73b959ddd8\
             5927461b7d55139cdb371fb2392bed800df84829bdde95a709996f8c9a2a8cf7\
             af25b8380426cf4a",
        pk: "0df84829bdde95a709996f8c9a2a8cf7af25b8380426cf4a292b3c5f632b9af9\
             15571cbb3c53cc0ce904336242234715",
        msg: "",
        ctx: "",
        rnd: "",
        sig: "",
    },
    SigVector {
        sk: "8b6a01dba43d620d320522d0489f771a402c250a14056ce15e9f33d90a44b2d6\
             c5961cc92e365bdb9415010c93e61ce7f068d6ec756d0a621934983eed2c7a01\
             e099c696faf40c3da60b8f1c0702d0da5809c04170de5ea15017835515345b22",
        pk: "f068d6ec756d0a621934983eed2c7a01e099c696faf40c3da60b8f1c0702d0da\
             5809c04170de5ea15017835515345b22",
        msg: "cb",
        ctx: "",
        rnd: "",
        sig: "sha3-256:42357ff2e9e5a9c811c8ac24d343ecaaf6764c82606ab2b96cef6b1e96dbd919",
    },
];
// SLH-DSA-SHAKE-192f.
static SHAKE_192F: &[SigVector] = &[
    SigVector {
        sk: "34ce82763faca5c55561f7c757403f752965b3de6a244299d376fcb8fa65f0c8\
             191c7a9b0d16f468a0b84f34503c9c744bba54e1d3ef9f8725f5147641f6ef74\
             17b8969c3a42e82f",
        pk: "4bba54e1d3ef9f8725f5147641f6ef7417b8969c3a42e82f8493848f37617a2e\
             4c955b928f7c9475a69a4e429c412f9a",
        msg: "",
        ctx: "",
        rnd: "",
        sig: "",
    },
    SigVector {
        sk: "ba69c7afa67698593d62d759c7cbe84abc6d3ba834057ce1b6ccf98b405f600d\
             5f631648fb654e24db4d9cbcfc8caf9b43f567710aa3ef9bae0071aff8984a12\
             196d28bd3cfb3e0d3115d15d1dc9dde7e3d1699768c7865eb8d0b32ab026ef76",
        pk: "43f567710aa3ef9bae0071aff8984a12196d28bd3cfb3e0d3115d15d1dc9dde7\
             e3d1699768c7865eb8d0b32ab026ef76",
        msg: "35",
        ctx: "5595be6a787314d9c32e685f1ebbdbe9356d61e481e64ef320b436eb1600ed40\
              5e43511e921a4a34523891b3e9c5a4f919e5682d5597a8a6b45184c2a8661154\
              e25224c2b4f5ce9e9bb77b2a8c0344a576de522855cf928306061361b8e6ebce\
              621eb62d6a1bd76c0dbdfde81aaeacc8b23da893347373987f8fdd8b61dc5b99\
              9f96d939cbf7e21f71879cc8681212e392753e147f8b643b5882244d3b49f3aa\
              8666fa2d923e3df151281e99afcb1aa4dd18d55587e2ff9ac46b7808e8344890\
              214b9483b6f0fc67cac6f77e2528a7d08a0d8283da15f61ae9b11d8fa607b749\
              a644c2569ba5b15f9baf6a7dfde84be1fb1e10a07eeed5e3a22f29684f9816",
        rnd: "",
        sig: "sha3-256:3b4773d43422473dd54d51f5f174e01c4eca0a01ad842ed77fa70b5caeadf7ca",
    },
];
// SLH-DSA-SHA2-256s.
static SHA2_256S: &[SigVector] = &[SigVector {
    sk: "d4466e3880072adab7912c3f611586dfab5a1eb795ac29346dbb3ebc78a99886\
             c5353a37929df10759c1563b51f6b220d9181f9fd048247038059561ec0b2c79\
             350173f770e5b16b2399f47885602d12ba18c1e41af0dc814a496e128b1cd7e2",
    pk: "350173f770e5b16b2399f47885602d12ba18c1e41af0dc814a496e128b1cd7e2\
             9306f92e3d8649facaab44b854c963e587cd93b9b7f146b678f3b1f0e74c9fdd",
    msg: "",
    ctx: "",
    rnd: "",
    sig: "",
}];
// SLH-DSA-SHAKE-256s.
static SHAKE_256S: &[SigVector] = &[SigVector {
    sk: "ff5f8fb96649e664d83377719c089390af3372b8ce8fb1cdb5bc309ffa4c5b9c\
             3efb56e7b995742825b3e54f49c262beea0e448d0acd9c583895a7d43f73d755\
             0251db115f174d2470af15cc57a75ed71f4a28a9d544cffee9dbf3ffe1788f52",
    pk: "0251db115f174d2470af15cc57a75ed71f4a28a9d544cffee9dbf3ffe1788f52\
             343f3c942f389822cb5db8c5fc21e4e7fb7b5becd5b1f1655c8db8755af5b4d6",
    msg: "",
    ctx: "",
    rnd: "",
    sig: "",
}];
// SLH-DSA-SHA2-256f.
static SHA2_256F: &[SigVector] = &[
    SigVector {
        sk: "c4711bde138615ea3fb84b813eef63b512f375956fac116688f9533128232564\
             4ba9e6cd1b3ee36c195b76bd61bfaee3a40d9fce630adb99a08306984c59b3f9\
             b3d367c8b4df405782060f5b302fe1074a715540a5a44ee0af79a71ce176e7a0",
        pk: "b3d367c8b4df405782060f5b302fe1074a715540a5a44ee0af79a71ce176e7a0\
             768d3ae1da73026e447a987de208ff5561eb27100f23d72c9826d1bc8f33e971",
        msg: "",
        ctx: "",
        rnd: "",
        sig: "",
    },
    SigVector {
        sk: "7ab0d9cd2b74030c6989b1986d28d55dd0aab6318924e6ca9e96d2aeec6b4b65\
             f1d16b5dabdf01c1b3e6f07714ca9cd94556ffc7ee94103b5074c5b106a1e192\
             cff2c8e5af44eefba2029c0f31512fad0da29b1c8832d861971fa41550f6aa35\
             2b2cc7608e20a4fd31545e4805aed730fdd8ff1015d36928f95f8bd91066f06e",
        pk: "cff2c8e5af44eefba2029c0f31512fad0da29b1c8832d861971fa41550f6aa35\
             2b2cc7608e20a4fd31545e4805aed730fdd8ff1015d36928f95f8bd91066f06e",
        msg: "3e",
        ctx: "",
        rnd: "",
        sig: "sha3-256:e983c2a0c78790d4edf57aaa0be3d53b96366676f270095a488115632a61f1e4",
    },
];
// SLH-DSA-SHAKE-256f.
static SHAKE_256F: &[SigVector] = &[
    SigVector {
        sk: "8d2961b709d8e78fc87292d681889c88b3a641ff2b8b7d478fd80c09560a838b\
             e6d7ce3422c74210f9aa6d694b4e02543f8fcd664094bea369e0fc8d7cfbc538\
             d435bd344b6c021bcb24de12b5b59857c26132fd17dd1fbc8b252a453af3fd53",
        pk: "d435bd344b6c021bcb24de12b5b59857c26132fd17dd1fbc8b252a453af3fd53\
             d5996acc6a94aa14e576382ecde5a5f7d712bf94900db608721fa450d30348f0",
        msg: "",
        ctx: "",
        rnd: "",
        sig: "",
    },
    SigVector {
        sk: "311a007bc49d284dd62b2b0f43ec14709f3f8734362aaa6b45d8b997b2aa0ed4\
             6aca141c6e64d4e3a9c986ed92704d0705969012e98e0da93f94dd9bffc3e5c2\
             94222579c71c1a1c3b4387902ebd9792bdc3429c019aac7f92043fc34e74f990\
             9013945fbe83632a9595b07d874d6fbbd9f64a62a21b637205b3f78d10709f51",
        pk: "94222579c71c1a1c3b4387902ebd9792bdc3429c019aac7f92043fc34e74f990\
             9013945fbe83632a9595b07d874d6fbbd9f64a62a21b637205b3f78d10709f51",
        msg: "43",
        ctx: "42481b195923",
        rnd: "",
        sig: "sha3-256:45d312859c92b5e2e52b7d431f90d29a0292deb6a91ffe1426f06b87c8f900e0",
    },
];

/// The registry name of FIPS 205 set `p`, e.g. `slhdsa-sha2-128s`.
fn api_name(p: &Params) -> String {
    p.name
        .strip_prefix("SLH-DSA-")
        .map(|s| alloc::format!("slhdsa-{}", s.to_ascii_lowercase()))
        .unwrap_or_default()
}

/// SLH-DSA known-answer vectors by algorithm name.
pub(crate) fn sig_kat(name: &str) -> Option<&'static [SigVector]> {
    Some(match name {
        "slhdsa-sha2-128s" => SHA2_128S,
        "slhdsa-shake-128s" => SHAKE_128S,
        "slhdsa-sha2-128f" => SHA2_128F,
        "slhdsa-shake-128f" => SHAKE_128F,
        "slhdsa-sha2-192s" => SHA2_192S,
        "slhdsa-shake-192s" => SHAKE_192S,
        "slhdsa-sha2-192f" => SHA2_192F,
        "slhdsa-shake-192f" => SHAKE_192F,
        "slhdsa-sha2-256s" => SHA2_256S,
        "slhdsa-shake-256s" => SHAKE_256S,
        "slhdsa-sha2-256f" => SHA2_256F,
        "slhdsa-shake-256f" => SHAKE_256F,
        _ => return None,
    })
}

/// The registration of `name` (`slhdsa-…`, or its driver name
/// `slhdsa-…-generic`), for the registry to add on first lookup.
pub(crate) fn on_demand(name: &str) -> Option<(AlgInfo, Imp)> {
    let name = name.strip_suffix("-generic").unwrap_or(name);
    let p = params::ALL.iter().find(|p| api_name(p) == name)?;
    let info = AlgInfo {
        name: String::from(name),
        driver: alloc::format!("{name}-generic"),
        priority: PRIORITY_GENERIC,
        kind: Kind::Sig,
        block_size: 0,
        out_size: p.sig_len(),
        iv_size: 0,
        key_sizes: Vec::new(),
        offload: false,
    };
    Some((info, Imp::Sig(Arc::new(SlhDsa(*p)))))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_cover_every_set_and_have_vectors() {
        for p in params::ALL.iter() {
            let name = api_name(p);
            assert!(sig_kat(&name).is_some(), "{name}");
            let (info, _) = on_demand(&name).expect("on demand");
            assert_eq!(info.driver, alloc::format!("{name}-generic"));
            assert!(on_demand(&info.driver).is_some());
        }
        assert_eq!(api_name(&params::SHAKE_256F), "slhdsa-shake-256f");
        assert!(on_demand("slhdsa-sha2-512f").is_none());
    }
}
