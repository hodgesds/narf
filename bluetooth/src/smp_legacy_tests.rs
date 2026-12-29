// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! LE legacy pairing: the functions against the sample data of the
//! specification (Vol 3 Part H Appendix D, also in Linux `test_c1` and
//! `test_s1`), and both state machines against each other.

use alloc::vec::Vec;
use core::cell::Cell;

use narf_filesystem::bluetooth::{BT_SECURITY_FIPS, BT_SECURITY_HIGH};
use narf_kernel_test::{kernel_test_in, TestResult};

use super::{
    c1, s1, ConfirmInputs, Initiator, IoCapability, KeyOffer, PairingError, PairingMethod,
    PairingState, Pdu, Responder, ResponderState, SecureConnections, SmpAttention, SmpCrypto,
    SMP_CENTRAL_IDENTIFICATION, SMP_ENCRYPTION_INFORMATION, SMP_SIGNING_INFORMATION,
};

/// Real AES with randoms that count up from the given one. Legacy pairing
/// uses no curve, so the key pair is made up.
#[derive(Debug)]
struct Counting(Cell<u8>);

impl SmpCrypto for Counting {
    fn p256_keygen(&self) -> Option<([u8; 32], [u8; 32], [u8; 32])> {
        Some(([1; 32], [self.0.get(); 32], [2; 32]))
    }
    fn p256_dh(&self, _: &[u8; 32], _: &[u8; 32], _: &[u8; 32]) -> Option<[u8; 32]> {
        Some([3; 32])
    }
    fn aes_cmac(&self, key: &[u8; 16], data: &[u8]) -> [u8; 16] {
        narf_crypto::cmac_aes128::cmac_aes128(key, data)
    }
    fn rand128(&self) -> Option<[u8; 16]> {
        self.0.set(self.0.get().wrapping_add(1));
        Some([self.0.get(); 16])
    }
}

const CENTRAL: [u8; 7] = [1, 0xa6, 0xa5, 0xa4, 0xa3, 0xa2, 0xa1];
const PERIPHERAL: [u8; 7] = [0, 0xb6, 0xb5, 0xb4, 0xb3, 0xb2, 0xb1];

fn smoke_smp_legacy_functions() -> TestResult {
    let crypto = Counting(Cell::new(0));
    let r = [
        0xe0, 0x2e, 0x70, 0xc6, 0x4e, 0x27, 0x88, 0x63, 0x0e, 0x6f, 0xad, 0x56, 0x21, 0xd5, 0x83,
        0x57,
    ];
    let inputs = ConfirmInputs {
        request: &[0x01, 0x01, 0x00, 0x00, 0x10, 0x07, 0x07],
        response: &[0x02, 0x03, 0x00, 0x00, 0x08, 0x00, 0x05],
        initiating: &CENTRAL,
        responding: &PERIPHERAL,
    };
    let confirm = [
        0x86, 0x3b, 0xf1, 0xbe, 0xc5, 0x4d, 0xa7, 0xd2, 0xea, 0x88, 0x89, 0x87, 0xef, 0x3f, 0x1e,
        0x1e,
    ];
    if c1(&crypto, &[0; 16], &r, &inputs) != confirm {
        return TestResult::Fail("c1 does not give the confirm value of the sample");
    }
    let mut srand = [0u8; 16];
    srand[..8].copy_from_slice(&[0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11]);
    let mut mrand = [0u8; 16];
    mrand[..8].copy_from_slice(&[0x00, 0xff, 0xee, 0xdd, 0xcc, 0xbb, 0xaa, 0x99]);
    let stk = [
        0x62, 0xa0, 0x6d, 0x79, 0xae, 0x16, 0x42, 0x5b, 0x9b, 0xf4, 0xb0, 0xe8, 0xf0, 0xe1, 0x1f,
        0x9a,
    ];
    if s1(&crypto, &[0; 16], &srand, &mrand) != stk {
        return TestResult::Fail("s1 does not give the short term key of the sample");
    }
    TestResult::Pass
}
kernel_test_in!("bluetooth/smp", smoke_smp_legacy_functions);

type Pair = (Initiator<Counting>, Responder<Counting>);

/// The two sides with these IO capabilities, of which the initiator does no
/// Secure Connections.
fn sides(initiator_io: IoCapability, responder_io: IoCapability) -> Pair {
    let crypto = |first| Counting(Cell::new(first));
    let mut i = Initiator::with_io_capability(crypto(0x10), CENTRAL, PERIPHERAL, initiator_io);
    let mut r = Responder::with_io_capability(crypto(0x80), CENTRAL, PERIPHERAL, responder_io);
    i.offer(KeyOffer {
        secure: SecureConnections::Off,
        ..KeyOffer::default()
    });
    r.offer(KeyOffer::default());
    (i, r)
}

/// The one PDU of an answer.
fn one(out: Result<Vec<Pdu>, PairingError>) -> Result<Pdu, &'static str> {
    match out.as_deref() {
        Ok([pdu]) => Ok(pdu.clone()),
        Ok(_) => Err("a step was not answered with one PDU"),
        Err(_) => Err("a step was refused"),
    }
}

/// Exchange the features, answer the users' questions and go on to where
/// both have the short term key. `typed` is what a user who types a passkey
/// adds to the one shown.
fn authenticate(pair: &mut Pair, typed: u32) -> Result<(), &'static str> {
    let (i, r) = pair;
    let response = one(r.feed(&i.start()))?;
    let mut to_responder = i.feed(&response).map_err(|_| "the response was refused")?;
    let (at_i, at_r) = (i.take_attention(), r.take_attention());
    // The initiator's Confirm may be there before the responder's user is.
    let mut to_initiator = Vec::new();
    match (at_i, at_r) {
        (Some(SmpAttention::AuthorizePairing(0)), Some(SmpAttention::AuthorizePairing(0))) => {
            to_responder = i
                .confirm_numeric_comparison(true)
                .map_err(|_| "a yes was refused")?;
        }
        (Some(SmpAttention::PasskeyNotify(shown)), Some(SmpAttention::PasskeyRequest)) => {
            let early = one(Ok(core::mem::take(&mut to_responder)))?;
            if r.feed(&early) != Ok(Vec::new()) {
                return Err("a Confirm was answered before the user was");
            }
            to_initiator = r
                .provide_passkey(shown + typed)
                .map_err(|_| "a passkey was refused")?;
        }
        (Some(SmpAttention::PasskeyRequest), Some(SmpAttention::PasskeyNotify(shown))) => {
            to_responder = i
                .provide_passkey(shown + typed)
                .map_err(|_| "a passkey was refused")?;
        }
        _ => return Err("the users were asked for something else"),
    }
    if at_r == Some(SmpAttention::AuthorizePairing(0)) {
        let early = one(Ok(core::mem::take(&mut to_responder)))?;
        if r.feed(&early) != Ok(Vec::new()) {
            return Err("a Confirm was answered before the user was");
        }
        to_initiator = r
            .confirm_numeric_comparison(true)
            .map_err(|_| "a yes was refused")?;
    }
    if to_initiator.is_empty() {
        to_initiator = alloc::vec![one(r.feed(&one(Ok(to_responder))?))?];
    }
    let mrand = one(i.feed(&one(Ok(to_initiator))?))?;
    let srand = match r.feed(&mrand) {
        Err(PairingError::BadConfirm) => return Err("wrong passkey"),
        out => one(out)?,
    };
    if i.feed(&srand) != Ok(Vec::new()) {
        return Err("the responder's random was refused");
    }
    if i.state != PairingState::AuthComplete || r.state != ResponderState::AuthComplete {
        return Err("the two sides do not wait for the encryption");
    }
    if i.is_secure() || r.is_secure() || i.ltk != r.ltk || i.ltk == [0; 16] {
        return Err("the two sides do not have the same short term key");
    }
    Ok(())
}

/// Two sides of which one does no Secure Connections pair by whatever their
/// IO capabilities allow, end up with one short term key, and hand each
/// other their long term keys.
fn smoke_smp_legacy_pairing() -> TestResult {
    use IoCapability::{DisplayYesNo, KeyboardDisplay, KeyboardOnly, NoInputNoOutput};

    let cases = [
        (NoInputNoOutput, DisplayYesNo, PairingMethod::JustWorks),
        (
            DisplayYesNo,
            KeyboardDisplay,
            PairingMethod::PasskeyEntryInitiatorDisplays,
        ),
        (
            KeyboardDisplay,
            KeyboardDisplay,
            PairingMethod::PasskeyEntryInitiatorDisplays,
        ),
        (
            KeyboardOnly,
            DisplayYesNo,
            PairingMethod::PasskeyEntryResponderDisplays,
        ),
    ];
    for (initiator_io, responder_io, method) in cases {
        let mut pair = sides(initiator_io, responder_io);
        if let Err(e) = authenticate(&mut pair, 0) {
            return TestResult::Fail(e);
        }
        let (mut i, mut r) = pair;
        if i.method != method || r.method != method {
            return TestResult::Fail("the IO capabilities gave another method");
        }
        // The Peripheral hands out its keys first.
        if !i.begin_distribution().is_empty() {
            return TestResult::Fail("the initiator did not wait for the responder's keys");
        }
        let codes = [
            SMP_ENCRYPTION_INFORMATION,
            SMP_CENTRAL_IDENTIFICATION,
            SMP_SIGNING_INFORMATION,
        ];
        let from_responder = r.begin_distribution();
        let mut from_initiator = Vec::new();
        for pdu in &from_responder {
            match i.feed(pdu) {
                Ok(out) => from_initiator = out,
                Err(_) => return TestResult::Fail("the initiator refused a key"),
            }
        }
        if from_initiator.iter().any(|pdu| r.feed(pdu).is_err()) {
            return TestResult::Fail("the responder refused a key");
        }
        if !from_responder.iter().map(|pdu| pdu.code).eq(codes)
            || !from_initiator.iter().map(|pdu| pdu.code).eq(codes)
        {
            return TestResult::Fail("other keys were handed out");
        }
        let ((i_peer, i_own), (r_peer, r_own)) = (i.legacy_keys(), r.legacy_keys());
        if i_peer.is_none() || i_peer != r_own || r_peer.is_none() || r_peer != i_own {
            return TestResult::Fail("the long term keys did not arrive as they are");
        }
        if i_peer == r_peer || i.state != PairingState::Done || r.state != ResponderState::Done {
            return TestResult::Fail("the pairing did not end with each side's own key");
        }
    }
    TestResult::Pass
}
kernel_test_in!("bluetooth/smp", smoke_smp_legacy_pairing);

/// What ends a legacy pairing: a wrong passkey, the user's no, a side that
/// takes nothing but Secure Connections, and a link that needs more than Just
/// Works. One that needs a key from Secure Connections gets the best there is.
fn smoke_smp_legacy_pairing_refused() -> TestResult {
    use IoCapability::{DisplayYesNo, KeyboardOnly, NoInputNoOutput};

    let mut pair = sides(DisplayYesNo, KeyboardOnly);
    if authenticate(&mut pair, 1) != Err("wrong passkey") {
        return TestResult::Fail("a wrong passkey was taken");
    }
    let (mut i, mut r) = sides(DisplayYesNo, DisplayYesNo);
    if r.feed(&i.start()) != Err(PairingError::AuthRequirements) {
        return TestResult::Fail("two displays gave a key protected against a middleman");
    }
    let (mut i, mut r) = sides(NoInputNoOutput, DisplayYesNo);
    let response = one(r.feed(&i.start()));
    if r.confirm_numeric_comparison(false) != Err(PairingError::PasskeyEntryFailed) {
        return TestResult::Fail("the user's no went unheard");
    }
    let Ok(response) = response else {
        return TestResult::Fail("the request was not answered");
    };
    i.require_level(BT_SECURITY_FIPS);
    if i.feed(&response) != Err(PairingError::AuthRequirements) {
        return TestResult::Fail("Just Works was taken for a link that needs more");
    }
    let (mut i, mut r) = sides(NoInputNoOutput, NoInputNoOutput);
    r.offer(KeyOffer {
        secure: SecureConnections::Only,
        ..KeyOffer::default()
    });
    if r.feed(&i.start()) != Err(PairingError::AuthRequirements) {
        return TestResult::Fail("a Secure Connections Only responder took a legacy pairing");
    }
    let (mut i, mut r) = sides(NoInputNoOutput, NoInputNoOutput);
    i.offer(KeyOffer {
        secure: SecureConnections::Only,
        ..KeyOffer::default()
    });
    r.offer(KeyOffer {
        secure: SecureConnections::Off,
        ..KeyOffer::default()
    });
    let answer = one(r.feed(&i.start())).map(|rsp| i.feed(&rsp));
    if answer != Ok(Err(PairingError::AuthRequirements)) {
        return TestResult::Fail("a Secure Connections Only initiator took a legacy pairing");
    }
    let mut pair = sides(KeyboardOnly, DisplayYesNo);
    pair.0.require_level(BT_SECURITY_HIGH);
    match authenticate(&mut pair, 0) {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
kernel_test_in!("bluetooth/smp", smoke_smp_legacy_pairing_refused);

/// A responder that has agreed on Secure Connections goes on with a legacy
/// pairing when the initiator turns out to do that, for Just Works alone.
fn smoke_smp_legacy_fallback() -> TestResult {
    let confirm = Pdu {
        code: super::SMP_PAIRING_CONFIRM,
        payload: alloc::vec![7; 16],
    };
    for (io, falls_back) in [
        (IoCapability::NoInputNoOutput, true),
        (IoCapability::DisplayYesNo, false),
    ] {
        let (mut i, mut r) = sides(io, io);
        i.offer(KeyOffer::default());
        if one(r.feed(&i.start())).is_err() || !r.is_secure() {
            return TestResult::Fail("the two did not agree on Secure Connections");
        }
        let out = r.feed(&confirm);
        if falls_back {
            let asked = r.take_attention() == Some(SmpAttention::AuthorizePairing(0));
            let answer = r.confirm_numeric_comparison(true);
            if out != Ok(Vec::new()) || !asked || r.is_secure() || one(answer).is_err() {
                return TestResult::Fail("a legacy initiator was not paired with");
            }
        } else if out.is_ok() {
            return TestResult::Fail("a passkey pairing fell back to Just Works");
        }
    }
    TestResult::Pass
}
kernel_test_in!("bluetooth/smp", smoke_smp_legacy_fallback);
