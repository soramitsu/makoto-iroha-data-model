//! Compare the public record independently of transaction and lifecycle authorization.
use iroha_allocation::AllocationBudget;
use iroha_core::beacon::{
    FinalizedGlobalThresholdBeaconKeySessionRecordV1 as Record,
    global_threshold_beacon_dkg_event_hash_v1 as event_hash,
};
use norito::codec::{decode_adaptive, encode_adaptive};
use std::{env, fs, path::PathBuf};

fn main() {
    let mut args = env::args_os().skip(1);
    let original: Record = decode_adaptive(&fs::read(args.next().unwrap()).unwrap()).unwrap();
    let out = PathBuf::from(args.next().unwrap());
    if out == PathBuf::from("--verify-derived") {
        let points = fs::read(args.next().unwrap()).unwrap();
        assert!(args.next().is_none());
        println!("{}", u8::from(verify_derived(original, &points)));
        return;
    }
    assert_eq!(original.activated_at_height, Some(9));
    fs::write(out.join("complete-record"), encode_adaptive(&original)).unwrap();
    for omitted in [false, true] {
        let stream = ceremony(&original, omitted);
        fs::write(
            out.join(if omitted { "omitted" } else { "complete" }),
            stream,
        )
        .unwrap();
    }
    for (name, variant) in [
        ("adversarial", Variant::Refusals),
        ("withheld", Variant::Withheld),
        ("squat", Variant::Squat),
    ] {
        fs::write(out.join(name), adversarial(&original, variant)).unwrap();
    }
    fs::write(out.join("adversarial-record"), encode_adaptive(&original)).unwrap();
    let target = next_attempt(&original);
    fs::write(out.join("reordered"), ceremony(&target, false)).unwrap();
    fs::write(out.join("reordered-record"), encode_adaptive(&target)).unwrap();
    let frame = fs::read(args.next().unwrap()).unwrap();
    let roster: Vec<_> = original
        .session
        .adaptive_dkg
        .recipient_keys
        .iter()
        .map(|k| k.validator.clone())
        .collect();
    for case in [
        "install",
        "wrong-height",
        "wrong-quorum",
        "wrong-order",
        "wrong-roster",
        "other-session",
        "other-transcript",
        "previous",
        "missing-signer",
    ] {
        let mut instruction:iroha_data_model::isi::consensus_keys::ApplyThresholdKeyLifecycleCertificateV1=norito::decode_canonical(&frame).unwrap();
        let cert = &mut instruction.certificate;
        match case {
            "install" => (),
            "wrong-height" => cert.effective_height += 1,
            "wrong-quorum" => cert.quorum -= 1,
            "wrong-order" => cert.signatures.swap(0, 1),
            "wrong-roster" => cert.roster_hash = cert.transcript_hash,
            "other-session" => cert.session_id = cert.transcript_hash,
            "other-transcript" => cert.transcript_hash = cert.session_id,
            "previous" => cert.expected_active_session_id = Some(cert.transcript_hash),
            "missing-signer" => {
                cert.signatures.pop();
            }
            _ => unreachable!(),
        }
        let accepted = iroha_core::state::verify_threshold_key_lifecycle_certificate_v1(
            cert,
            &original.session.network_id,
            8,
            &roster,
        )
        .is_ok();
        assert_eq!(accepted, case == "install");
        fs::write(
            out.join(case),
            norito::encode_canonical(&instruction).unwrap(),
        )
        .unwrap();
        let boxed: iroha_data_model::isi::InstructionBox = instruction.into();
        assert_eq!(
            iroha_core::gas::meter_instruction(&boxed, &iroha_core::gas::DEFAULT_ZK_GAS).unwrap(),
            128
        );
        println!("certificate {case} {}", u8::from(accepted));
    }
    for case in [
        "valid",
        "group",
        "shares",
        "transcript",
        "qualification",
        "generator",
        "proof",
        "coefficient",
        "recipient",
        "delivery",
        "missing-edge",
        "acknowledgment",
        "early",
    ] {
        let mut record: Record = decode_adaptive(&encode_adaptive(&original)).unwrap();
        record.activated_at_height = None;
        let s = &mut record.session;
        let g = &mut s.adaptive_dkg;
        match case {
            "valid" => (),
            "group" => s.group_public_key = g.generator_h,
            "shares" => s.public_shares.swap(0, 1),
            "transcript" => s.transcript_hash = g.event_hash,
            "qualification" => g.qualified_dealers.swap(0, 1),
            "generator" => std::mem::swap(&mut g.generator_h, &mut g.generator_v),
            "proof" => {
                g.dealer_commitments[0].constant_term_proof.response =
                    g.dealer_commitments[1].constant_term_proof.response
            }
            "coefficient" => g.dealer_commitments[0].coefficient_commitments.swap(0, 1),
            "recipient" => g.recipient_keys.swap(0, 1),
            "delivery" => g.encrypted_shares[0].delivery_height = g.session.deliveries_end_height,
            "missing-edge" => {
                g.encrypted_shares.pop();
            }
            "acknowledgment" => {
                g.share_acceptances.pop();
            }
            "early" => g.finalized_at_height = g.session.acceptances_end_height - 1,
            _ => unreachable!(),
        }
        g.event_hash = event_hash(
            &g.session,
            &g.generator_h,
            &g.generator_v,
            &g.recipient_keys,
            &g.dealer_commitments,
            &g.encrypted_shares,
            &g.share_acceptances,
            &g.qualified_dealers,
            g.finalized_at_height,
        );
        s.dkg_contribution_hash = g.event_hash;
        let accepted = record
            .validate(&AllocationBudget::new(64 * 1024 * 1024))
            .is_ok();
        assert_eq!(accepted, case == "valid", "{case}");
        fs::write(out.join(case), encode_adaptive(&record)).unwrap();
        println!("record {case} {}", u8::from(accepted));
    }
}

// A trace contains original compact messages and the stock reducer's decision
// at that height. Negative controls are followed by a valid transition to
// detect accidental mutation of the retained prefix.
fn ceremony(record: &Record, omitted: bool) -> Vec<u8> {
    use iroha_core::beacon::{
        AdaptiveGlobalThresholdBeaconDkgCryptoV1, GlobalThresholdBeaconDkgStateV1,
    };
    let g = &record.session.adaptive_dkg;
    let session = g.session;
    let crypto = AdaptiveGlobalThresholdBeaconDkgCryptoV1;
    let mut state = GlobalThresholdBeaconDkgStateV1::new(
        session,
        &crypto,
        &AllocationBudget::new(128 * 1024 * 1024),
    )
    .unwrap();
    let mut out = vec![];
    fn bytes(out: &mut Vec<u8>, raw: &[u8]) {
        out.extend_from_slice(&(raw.len() as u64).to_le_bytes());
        out.extend_from_slice(raw);
    }
    out.extend_from_slice(&session.session_id);
    out.extend_from_slice(&session.attempt_id);
    out.extend_from_slice(&session.authority_generation.to_le_bytes());
    out.extend_from_slice(&session.roster_hash);
    bytes(&mut out, &encode_adaptive(&session));
    out.extend_from_slice(&g.generator_h);
    out.extend_from_slice(&g.generator_v);
    macro_rules! row {
        ($kind:expr,$height:expr,$value:expr,$call:expr,$expected:expr) => {{
            let ok = $call.is_ok();
            assert_eq!(ok, $expected);
            out.push($kind);
            out.extend_from_slice(&$height.to_le_bytes());
            bytes(&mut out, &encode_adaptive($value));
            out.push(u8::from(ok));
        }};
    }
    let start = session.start_height;
    let first = &g.dealer_commitments[0];
    row!(
        2,
        start,
        first,
        state.record_dealer_commitment(start, first, &crypto),
        false
    );
    for key in g.recipient_keys.iter().rev() {
        row!(1, start, key, state.record_recipient_key(start, key), true);
    }
    let key = &g.recipient_keys[0];
    row!(1, start, key, state.record_recipient_key(start, key), true);
    let mut truncated = encode_adaptive(first);
    truncated.pop().unwrap();
    let bad: Result<iroha_data_model::consensus::GlobalThresholdBeaconDkgDealerCommitmentV1, _> =
        decode_adaptive(&truncated);
    assert!(bad.is_err());
    out.push(2);
    out.extend_from_slice(&start.to_le_bytes());
    bytes(&mut out, &truncated);
    out.push(0);
    let keys = iroha_core::sumeragi::test_chain::fixture_keys();
    let sign = |index: u16, message: &[u8]| {
        let validator = &g.recipient_keys[usize::from(index - 1)].validator;
        let key = keys
            .iter()
            .find(|k| k.public_key() == validator.public_key())
            .unwrap();
        iroha_crypto::Signature::new(key.private_key(), message)
    };
    let mut malformed = first.clone();
    malformed.constant_term_proof.response = g.dealer_commitments[1].constant_term_proof.response;
    // A valid outer signature isolates the inner proof equation.
    malformed.signature = sign(
        malformed.dealer_index,
        &iroha_core::beacon::global_threshold_beacon_dkg_dealer_commitment_preimage_v1(
            &session, &malformed,
        ),
    );
    row!(
        2,
        start,
        &malformed,
        state.record_dealer_commitment(start, &malformed, &crypto),
        false
    );
    for dealer in g.dealer_commitments.iter().skip(usize::from(omitted)) {
        row!(
            2,
            start,
            dealer,
            state.record_dealer_commitment(start, dealer, &crypto),
            true
        );
    }
    let last = g.dealer_commitments.last().unwrap();
    row!(
        2,
        start,
        last,
        state.record_dealer_commitment(start, last, &crypto),
        true
    );
    let late = session.commitments_end_height;
    row!(
        2,
        late,
        last,
        state.record_dealer_commitment(late, last, &crypto),
        false
    );
    let mut deliveries = g.encrypted_shares.iter().collect::<Vec<_>>();
    deliveries.sort_by_key(|e| e.delivery_height);
    for edge in deliveries {
        let h = edge.delivery_height;
        let mut wrong = edge.clone();
        wrong.recipient_index = edge.recipient_index % 4 + 1;
        wrong.signature = sign(
            wrong.dealer_index,
            &iroha_core::beacon::global_threshold_beacon_dkg_encrypted_share_preimage_v1(
                &session, &wrong,
            ),
        );
        row!(3, h, &wrong, state.record_encrypted_share(h, &wrong), false);
        let ok = !omitted || edge.dealer_index != 1;
        row!(3, h, edge, state.record_encrypted_share(h, edge), ok);
        row!(3, h, edge, state.record_encrypted_share(h, edge), ok);
        // A different, correctly signed ciphertext cannot displace the first.
        let mut conflict = edge.clone();
        conflict.encrypted_share[0] ^= 1;
        conflict.signature = sign(
            conflict.dealer_index,
            &iroha_core::beacon::global_threshold_beacon_dkg_encrypted_share_preimage_v1(
                &session, &conflict,
            ),
        );
        row!(
            3,
            h,
            &conflict,
            state.record_encrypted_share(h, &conflict),
            false
        );
    }
    row!(1, start, key, state.record_recipient_key(start, key), false);
    let mut accepted = g.share_acceptances.iter().collect::<Vec<_>>();
    accepted.sort_by_key(|a| a.accepted_height);
    for a in accepted {
        let h = a.accepted_height;
        let ok = !omitted || a.dealer_index != 1;
        row!(4, h, a, state.record_share_acceptance(h, a), ok);
    }
    let end = session.acceptances_end_height;
    for (height, expected) in [(end - 1, false), (end, !omitted), (end + 1, false)] {
        let result = state.finalize(height, &crypto);
        assert_eq!(result.is_ok(), expected);
        out.push(5);
        out.extend_from_slice(&height.to_le_bytes());
        out.push(u8::from(expected));
        if let Ok(key) = result {
            assert_eq!(key.group_public_key, record.session.group_public_key);
            assert_eq!(key.public_shares, record.session.public_shares);
            out.extend_from_slice(&key.group_public_key);
            for share in &key.public_shares {
                out.extend_from_slice(&share.public_key_share);
            }
        }
    }
    // A previously valid retry must fail after either terminal outcome.
    let prior = g
        .share_acceptances
        .iter()
        .filter(|a| a.dealer_index != 1)
        .max_by_key(|a| a.accepted_height)
        .unwrap();
    let h = prior.accepted_height;
    row!(4, h, prior, state.record_share_acceptance(h, prior), false);
    out.push(0);
    out
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Variant {
    // One complete ceremony with signed refusals interleaved in every phase.
    Refusals,
    // Dealer 2 never delivers its edge to recipient 3, so the graph is incomplete.
    Withheld,
    // A non-member registers a validly self-signed key before the roster is complete.
    Squat,
}

// Each negative message is re-signed by the key the named defect calls for, so
// only that defect separates it from an admissible message. The stock reducer
// must decide as stated; the decision is recorded for the Makoto reducer.
fn adversarial(record: &Record, variant: Variant) -> Vec<u8> {
    use iroha_core::beacon::{
        AdaptiveGlobalThresholdBeaconDkgCryptoV1, GlobalThresholdBeaconDkgStateV1,
        global_threshold_beacon_dkg_dealer_commitment_preimage_v1 as commitment_preimage,
        global_threshold_beacon_dkg_encrypted_share_preimage_v1 as edge_preimage,
        global_threshold_beacon_dkg_recipient_key_preimage_v1 as key_preimage,
        global_threshold_beacon_dkg_share_acceptance_preimage_v1 as acceptance_preimage,
    };
    use iroha_crypto::{Algorithm, KeyPair, Signature};
    let g = &record.session.adaptive_dkg;
    let session = g.session;
    let crypto = AdaptiveGlobalThresholdBeaconDkgCryptoV1;
    let mut state = GlobalThresholdBeaconDkgStateV1::new(
        session,
        &crypto,
        &AllocationBudget::new(128 * 1024 * 1024),
    )
    .unwrap();
    let mut out = vec![];
    fn bytes(out: &mut Vec<u8>, raw: &[u8]) {
        out.extend_from_slice(&(raw.len() as u64).to_le_bytes());
        out.extend_from_slice(raw);
    }
    out.extend_from_slice(&session.session_id);
    out.extend_from_slice(&session.attempt_id);
    out.extend_from_slice(&session.authority_generation.to_le_bytes());
    out.extend_from_slice(&session.roster_hash);
    bytes(&mut out, &encode_adaptive(&session));
    out.extend_from_slice(&g.generator_h);
    out.extend_from_slice(&g.generator_v);
    macro_rules! row {
        ($kind:expr,$height:expr,$value:expr,$call:expr,$expected:expr,$what:expr) => {{
            let ok = $call.is_ok();
            assert_eq!(ok, $expected, "{}", $what);
            out.push($kind);
            out.extend_from_slice(&$height.to_le_bytes());
            bytes(&mut out, &encode_adaptive($value));
            out.push(u8::from(ok));
        }};
    }
    let keys = iroha_core::sumeragi::test_chain::fixture_keys();
    let outsider = KeyPair::from_seed(vec![0x5a; 32], Algorithm::BlsNormal);
    assert!(keys.iter().all(|k| k.public_key() != outsider.public_key()));
    let key = |i: u16| g.recipient_keys.iter().find(|k| k.recipient_index == i).unwrap();
    let dealer = |i: u16| g.dealer_commitments.iter().find(|c| c.dealer_index == i).unwrap();
    let member = |i: u16| {
        keys.iter()
            .find(|k| k.public_key() == key(i).validator.public_key())
            .unwrap()
    };
    let start = session.start_height;
    let mut edges = g.encrypted_shares.iter().collect::<Vec<_>>();
    edges.sort_by_key(|e| e.delivery_height);
    let mut accepted = g.share_acceptances.iter().collect::<Vec<_>>();
    accepted.sort_by_key(|a| a.accepted_height);
    let end = session.acceptances_end_height;
    if variant == Variant::Squat {
        let mut foreign = key(2).clone();
        foreign.validator.public_key = outsider.public_key().clone();
        foreign.signature = Signature::new(outsider.private_key(), &key_preimage(&session, &foreign));
        // Rust admits the row: membership is only implied by the roster hash
        // once the last index is filled, which now can never succeed.
        row!(1, start, &foreign, state.record_recipient_key(start, &foreign), true, "squat");
        // Only a reused complete hybrid pair is refused; one shared half is admitted.
        let mut half = key(1).clone();
        half.x25519_public_key = key(3).x25519_public_key;
        half.signature = Signature::new(member(1).private_key(), &key_preimage(&session, &half));
        row!(1, start, &half, state.record_recipient_key(start, &half), true, "half hybrid");
        for (i, ok) in [(1, false), (3, true), (4, false), (2, false)] {
            row!(1, start, key(i), state.record_recipient_key(start, key(i)), ok, "after squat");
        }
        let result = state.finalize(end, &crypto);
        assert!(result.is_err());
        out.push(5);
        out.extend_from_slice(&end.to_le_bytes());
        out.push(0);
        out.push(0);
        return out;
    }
    let withheld = |d: u16, r: u16| variant == Variant::Withheld && d == 2 && r == 3;
    let e0 = edges[0];
    let a0 = accepted[0];
    if variant == Variant::Refusals {
        // Reordered dependencies: a delivery and an acceptance before their phase.
        row!(3, start, e0, state.record_encrypted_share(start, e0), false, "early delivery");
        row!(4, start, a0, state.record_share_acceptance(start, a0), false, "early acceptance");
    }
    for i in [2, 3, 4] {
        row!(1, start, key(i), state.record_recipient_key(start, key(i)), true, "key");
    }
    if variant == Variant::Refusals {
        // A non-member's self-signed key would complete a roster that hashes differently.
        let mut foreign = key(1).clone();
        foreign.validator.public_key = outsider.public_key().clone();
        foreign.signature = Signature::new(outsider.private_key(), &key_preimage(&session, &foreign));
        row!(1, start, &foreign, state.record_recipient_key(start, &foreign), false, "non-member key");
        // A member reusing another seat's validator identity.
        let mut reused = key(1).clone();
        reused.validator = key(2).validator.clone();
        reused.signature = Signature::new(member(2).private_key(), &key_preimage(&session, &reused));
        row!(1, start, &reused, state.record_recipient_key(start, &reused), false, "reused validator");
        // A member reusing another seat's complete hybrid key.
        let mut hybrid = key(1).clone();
        hybrid.x25519_public_key = key(2).x25519_public_key;
        hybrid.mlkem768_public_key = key(2).mlkem768_public_key.clone();
        hybrid.signature = Signature::new(member(1).private_key(), &key_preimage(&session, &hybrid));
        row!(1, start, &hybrid, state.record_recipient_key(start, &hybrid), false, "reused hybrid key");
    }
    row!(1, start, key(1), state.record_recipient_key(start, key(1)), true, "key 1");
    if variant == Variant::Refusals {
        let signed = |mut c: iroha_data_model::consensus::GlobalThresholdBeaconDkgDealerCommitmentV1,
                      by: &KeyPair| {
            c.signature = Signature::new(by.private_key(), &commitment_preimage(&session, &c));
            c
        };
        let mut wide = dealer(1).clone();
        wide.coefficient_commitments.push(dealer(2).coefficient_commitments[1]);
        let mut narrow = dealer(1).clone();
        narrow.coefficient_commitments.truncate(1);
        let mut fifth = dealer(1).clone();
        fifth.dealer_index = 5;
        let mut zeroth = dealer(1).clone();
        zeroth.dealer_index = 0;
        for (what, c) in [
            ("three coefficients", signed(wide, member(1))),
            ("one coefficient", signed(narrow, member(1))),
            ("dealer index five", signed(fifth, member(1))),
            ("dealer index zero", signed(zeroth, member(1))),
            ("non-member signature", signed(dealer(2).clone(), &outsider)),
            ("other member signature", signed(dealer(2).clone(), member(3))),
        ] {
            row!(2, start, &c, state.record_dealer_commitment(start, &c, &crypto), false, what);
        }
    }
    for i in 1..=4 {
        row!(2, start, dealer(i), state.record_dealer_commitment(start, dealer(i), &crypto), true, "dealer");
    }
    if variant == Variant::Refusals {
        // A second, differently dealt commitment from an admitted dealer.
        let mut other = dealer(3).clone();
        other.dealer_index = 2;
        other.signature = Signature::new(member(2).private_key(), &commitment_preimage(&session, &other));
        row!(2, start, &other, state.record_dealer_commitment(start, &other, &crypto), false, "equivocation");
        let late = session.commitments_end_height;
        row!(2, late, dealer(4), state.record_dealer_commitment(late, dealer(4), &crypto), false, "late commitment");
        let h = e0.delivery_height;
        let signed = |mut e: iroha_data_model::consensus::GlobalThresholdBeaconDkgEncryptedShareV1,
                      by: &KeyPair| {
            e.signature = Signature::new(by.private_key(), &edge_preimage(&session, &e));
            e
        };
        let mut beyond = e0.clone();
        beyond.recipient_index = 5;
        let mut nobody = e0.clone();
        nobody.recipient_index = 0;
        let mut claimed = e0.clone();
        claimed.delivery_height = h + 1;
        let receiver = if e0.recipient_index == e0.dealer_index {
            e0.dealer_index % 4 + 1
        } else {
            e0.recipient_index
        };
        for (what, e) in [
            ("recipient index five", signed(beyond, member(e0.dealer_index))),
            ("recipient index zero", signed(nobody, member(e0.dealer_index))),
            ("claimed later height", signed(claimed, member(e0.dealer_index))),
            ("non-member signature", signed(e0.clone(), &outsider)),
            ("recipient signature", signed(e0.clone(), member(receiver))),
        ] {
            row!(3, h, &e, state.record_encrypted_share(h, &e), false, what);
        }
        row!(4, h, a0, state.record_share_acceptance(h, a0), false, "acceptance during deliveries");
    }
    for e in &edges {
        let h = e.delivery_height;
        if withheld(e.dealer_index, e.recipient_index) {
            continue;
        }
        row!(3, h, *e, state.record_encrypted_share(h, e), true, "edge");
    }
    if variant == Variant::Refusals {
        let late = session.deliveries_end_height;
        let last = *edges.last().unwrap();
        row!(3, late, last, state.record_encrypted_share(late, last), false, "late delivery");
        let h = a0.accepted_height;
        let signed = |mut a: iroha_data_model::consensus::GlobalThresholdBeaconDkgShareAcceptanceV1,
                      by: &KeyPair| {
            a.signature = Signature::new(by.private_key(), &acceptance_preimage(&session, &a));
            a
        };
        let other = a0.recipient_index % 4 + 1;
        let mut index = a0.clone();
        index.recipient_index = other;
        let mut source = a0.clone();
        source.dealer_index = a0.dealer_index % 4 + 1;
        let mut claimed = a0.clone();
        claimed.accepted_height = h + 1;
        let mut forged = a0.clone();
        forged.encrypted_share_hash[0] ^= 1;
        let issuer = if a0.dealer_index == a0.recipient_index { other } else { a0.dealer_index };
        for (what, a) in [
            ("share for the wrong index", signed(index, member(other))),
            ("share from another dealer", signed(source, member(a0.recipient_index))),
            ("claimed later height", signed(claimed, member(a0.recipient_index))),
            ("other edge hash", signed(forged, member(a0.recipient_index))),
            ("non-member signature", signed(a0.clone(), &outsider)),
            ("dealer signature", signed(a0.clone(), member(issuer))),
        ] {
            row!(4, h, &a, state.record_share_acceptance(h, &a), false, what);
        }
    }
    for a in &accepted {
        let h = a.accepted_height;
        let ok = !withheld(a.dealer_index, a.recipient_index);
        row!(4, h, *a, state.record_share_acceptance(h, a), ok, "acceptance");
    }
    if variant == Variant::Refusals {
        let last = *accepted.last().unwrap();
        row!(4, end, last, state.record_share_acceptance(end, last), false, "late acceptance");
    }
    let complete = variant == Variant::Refusals;
    for (height, expected) in [(end - 1, false), (end, complete), (end + 1, false)] {
        let result = state.finalize(height, &crypto);
        assert_eq!(result.is_ok(), expected);
        out.push(5);
        out.extend_from_slice(&height.to_le_bytes());
        out.push(u8::from(expected));
        if let Ok(key) = result {
            assert_eq!(key.group_public_key, record.session.group_public_key);
            assert_eq!(key.public_shares, record.session.public_shares);
            out.extend_from_slice(&key.group_public_key);
            for share in &key.public_shares {
                out.extend_from_slice(&share.public_key_share);
            }
        }
    }
    out.push(0);
    out
}

// A preparing committee can assign another DKG position to an incumbent
// voter. This exercises the real next-generation public ceremony in isolation.
fn next_attempt(current: &Record) -> Record {
    use iroha_core::beacon::{
        ceremony::{GlobalBeaconCeremonyPlanV1, deal_global_beacon_at_logical_clock_v1},
        global_threshold_beacon_roster_hash_v1,
    };
    let g = &current.session.adaptive_dkg;
    let mut roster: Vec<_> = g
        .recipient_keys
        .iter()
        .map(|k| k.validator.clone())
        .collect();
    roster.rotate_left(1);
    let owners = iroha_core::sumeragi::test_chain::fixture_keys();
    let ordered = roster
        .iter()
        .map(|p| {
            owners
                .iter()
                .find(|k| k.public_key() == p.public_key())
                .unwrap()
        })
        .collect::<Vec<_>>();
    let mut target = g.session;
    target.session_id = [0x71; 32];
    target.attempt_id = [0x73; 32];
    target.authority_generation += 1;
    target.roster_hash = global_threshold_beacon_roster_hash_v1(&roster);
    target.start_height = 11;
    target.commitments_end_height = 12;
    target.deliveries_end_height = 13;
    target.acceptances_end_height = 14;
    let handles = (1..=4)
        .map(|i| format!("software://iroha/global-beacon/validator-{i}"))
        .collect();
    let plan = GlobalBeaconCeremonyPlanV1::new(target, roster, handles, 1).unwrap();
    let dealt = deal_global_beacon_at_logical_clock_v1(
        &plan,
        &ordered,
        &AllocationBudget::new(128 * 1024 * 1024),
    )
    .unwrap();
    let original: Record = decode_adaptive(&encode_adaptive(&dealt.record)).unwrap();
    let mut binding = iroha_core::beacon::GlobalThresholdBeaconSessionBindingV1 {
        network_id: original.session.network_id,
        session_id: original.session.session_id,
        roster_hash: target.roster_hash,
        transcript_hash: original.session.transcript_hash,
    };
    let budget = AllocationBudget::new(128 * 1024 * 1024);
    let validate = iroha_core::beacon::validate_global_threshold_beacon_session_v1;
    validate(&original.session, &binding, &budget).unwrap();
    binding.roster_hash = current.session.roster_hash;
    assert!(validate(&original.session, &binding, &budget).is_err());
    let fourth = &original.session.adaptive_dkg.recipient_keys[3];
    assert_eq!(fourth.validator, g.recipient_keys[0].validator);
    assert_eq!(fourth.recipient_index, 4);
    original
}

// Verify the public result produced by Makoto against the original Rust
// transcript, including its binding to the complete graph and final shares.
fn verify_derived(mut record: Record, points: &[u8]) -> bool {
    let Some((group, shares)) = points.split_first_chunk::<96>() else {
        return false;
    };
    if shares.len() != 4 * 96 || record.session.public_shares.len() != 4 {
        return false;
    }
    record.session.group_public_key = *group;
    for (share, bytes) in record
        .session
        .public_shares
        .iter_mut()
        .zip(shares.chunks_exact(96))
    {
        share.public_key_share.copy_from_slice(bytes);
    }
    record
        .validate(&AllocationBudget::new(128 * 1024 * 1024))
        .is_ok()
}
