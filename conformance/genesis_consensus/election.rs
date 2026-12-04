//! Compare the original signed NPoS election parameters with the frozen eligibility owner.
use super::*;
use iroha_data_model::{
    asset::AssetDefinitionId,
    nexus::ValidatorElectionPolicyV1,
    parameter::{CustomParameter, system::SumeragiNposParameters},
    transaction::TransactionEntrypoint,
};
fn render(p: &SumeragiNposParameters) {
    for n in [
        p.epoch_length_blocks().get(),
        u64::from(p.max_validators()),
        p.finality_margin_blocks(),
        p.evidence_horizon_blocks(),
        p.activation_lag_blocks(),
        p.slashing_delay_blocks(),
    ] {
        println!("{n}");
    }
    for b in p.epoch_seed() {
        println!("{b}");
    }
    for b in p.xor_asset_definition_id().aid_bytes() {
        println!("{b}");
    }
    for q in [p.min_self_bond(), p.min_nomination_bond()] {
        let s = q.to_string();
        println!("{}", s.len());
        for b in s.bytes() {
            println!("{b}");
        }
    }
}
pub(super) fn read(mode: &str, path: &Path) -> Option<()> {
    let data = fs::read(path).ok()?;
    if mode == "policy" {
        let p: SumeragiNposParameters = norito::json::from_slice(&data).ok()?;
        ValidatorElectionPolicyV1::from_npos_parameters(&p).ok()?;
        render(&p);
        return Some(());
    }
    let b = decode_framed_signed_block(&data).ok()?;
    if !b.header().is_genesis() {
        return None;
    }
    let handshake = signed_genesis_consensus_metadata(&b).ok()?;
    let mut p = None;
    for e in b.network_entrypoints() {
        let TransactionEntrypoint::External(tx) = e else {
            return None;
        };
        let Executable::Instructions(ops) = tx.instructions() else {
            return None;
        };
        for op in ops {
            let Some(set) = op.as_any().downcast_ref::<SetParameter>() else {
                continue;
            };
            let Parameter::Custom(c) = set.inner() else {
                continue;
            };
            if let Some(v) = SumeragiNposParameters::from_custom_parameter(c).ok()?
                && p.replace(v).is_some()
            {
                return None;
            }
        }
    }
    if matches!(ConsensusMode::from(handshake.mode), ConsensusMode::Npos) {
        let p = p?;
        ValidatorElectionPolicyV1::from_npos_parameters(&p).ok()?;
        println!("1");
        render(&p);
    } else {
        println!("0");
    }
    Some(())
}
pub(super) fn fixtures(template: &Path, out: &Path) -> Option<()> {
    let b = decode_framed_signed_block(&fs::read(template).ok()?).ok()?;
    let mut h = None;
    let mut n = None;
    for tx in b.external_transactions() {
        let Executable::Instructions(ops) = tx.instructions() else {
            continue;
        };
        for op in ops {
            if let Some(s) = op.as_any().downcast_ref::<SetParameter>()
                && let Parameter::Custom(p) = s.inner()
            {
                if *p.id() == SumeragiNposParameters::parameter_id() {
                    n = Some(p.clone());
                }
                if *p.id() == consensus_metadata::handshake_meta_id() {
                    h = Some(p.clone());
                }
            }
        }
    }
    let mut h = h?;
    h.payload = h
        .payload
        .get()
        .replace("\"Permissioned\"", "\"Npos\"")
        .parse()
        .ok()?;
    let n = n.unwrap_or_else(|| SumeragiNposParameters::default().into_custom_parameter());
    fs::write(out.join("npos.json"), n.payload.get()).ok()?;
    let aid = AssetDefinitionId::from_uuid_bytes([
        0x5e, 0xcd, 0x1e, 0x80, 0xac, 0x7d, 0x4d, 0x18, 0xb2, 0x27, 0x72, 0x09, 0x1a, 0x73, 0xfc,
        0x13,
    ])
    .ok()?;
    fs::write(out.join("synthetic-xor"), aid.to_string()).ok()?;
    let mut perm = h.clone();
    perm.payload = h
        .payload
        .get()
        .replace("\"Npos\"", "\"Permissioned\"")
        .parse()
        .ok()?;
    let mut foreign = n.clone();
    foreign.id = "other_election".parse().ok()?;
    let mut bad = n.clone();
    bad.payload = "{}".parse().ok()?;
    let mut value: norito::json::Value = norito::json::from_str(n.payload.get()).ok()?;
    *value.as_object_mut()?.get_mut("min_self_bond")? = "0.0000000001".into();
    let mut dust = n.clone();
    dust.payload = norito::json::to_json(&value).ok()?.parse().ok()?;
    let signer = KeyPair::from_seed(vec![198; 32], Algorithm::Ed25519);
    for (name, entries) in [
        ("required", vec![&h, &n]),
        ("missing", vec![&h]),
        ("foreign-only", vec![&h, &foreign]),
        ("duplicate-policy", vec![&h, &n, &n]),
        ("unrelated-included", vec![&foreign, &n, &h]),
        ("permissioned-empty", vec![&perm]),
        ("permissioned-valid", vec![&perm, &n]),
        ("permissioned-duplicate", vec![&n, &perm, &n]),
        ("permissioned-malformed", vec![&perm, &bad]),
        ("permissioned-dust", vec![&perm, &dust]),
        ("npos-dust", vec![&h, &dust]),
    ] {
        let mut b = BlockBuilder::new(BlockHeader::new(1.try_into().ok()?, None, None, 451, 0));
        for (i, entry) in entries.into_iter().enumerate() {
            let mut tx = TransactionBuilder::new_genesis(
                AccountId::new(signer.public_key().clone()),
                FeePaymentIntent::authority(Vec::new(), None),
            )
            .with_instructions([SetParameter::new(Parameter::Custom(
                CustomParameter::clone(entry),
            ))]);
            tx.set_creation_time(std::time::Duration::from_millis(400 + i as u64));
            b.push_transaction(tx.sign(signer.private_key()));
        }
        fs::write(
            out.join(name),
            b.build_with_signature(0, signer.private_key())
                .encode_wire()
                .ok()?,
        )
        .ok()?;
    }
    Some(())
}
