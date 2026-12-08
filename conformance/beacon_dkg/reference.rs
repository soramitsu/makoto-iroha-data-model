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
    assert_eq!(original.activated_at_height, Some(9));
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
