//! Independent frames and fingerprints from the native consensus owner.
use iroha_data_model::{
    block::decode_framed_signed_block,
    isi::SetParameter,
    parameter::{Parameter, system::SumeragiParameter},
    sumeragi_finality::{
        ChainParamsRecord, authenticated_genesis, consensus_configuration_fingerprint,
        signed_genesis_consensus_metadata,
    },
    transaction::Executable,
};
use std::{fs, path::Path};
pub fn read(path: &Path, epoch_path: &Path, tuple_path: &Path) -> Option<()> {
    let b = decode_framed_signed_block(&fs::read(path).ok()?).ok()?;
    let fingerprint = consensus_configuration_fingerprint(&b).ok()?;
    let metadata = signed_genesis_consensus_metadata(&b).ok()?;
    let epoch = authenticated_genesis(&b).ok()?.into_parts().0;
    let mut p = ChainParamsRecord {
        block_time_ms: metadata.block_cadence_ms.get(),
        ..Default::default()
    };
    for tx in b.external_transactions() {
        let Executable::Instructions(ins) = tx.instructions() else {
            return None;
        };
        for i in ins {
            if let Some(s) = i.as_any().downcast_ref::<SetParameter>()
                && let Parameter::Sumeragi(v) = s.inner()
            {
                match v {
                    SumeragiParameter::PayloadRetryIntervalMs(n) => {
                        p.payload_retry_interval_ms = n.get()
                    }
                    SumeragiParameter::ExecBudgetMs(n) => p.exec_budget_ms = n.get(),
                    SumeragiParameter::ApplyBudgetMs(n) => p.apply_budget_ms = n.get(),
                    SumeragiParameter::MaxBlockBytes(n) => p.max_block_bytes = n.get(),
                    SumeragiParameter::EpochLengthBlocks(n) => p.epoch_length_blocks = n.get(),
                    _ => {}
                }
            }
        }
    }
    fs::write(epoch_path, norito::encode_canonical(&epoch).ok()?).ok()?;
    let tuple = (iroha_data_model::sumeragi::PROTOCOL_VERSION, epoch, p);
    fs::write(tuple_path, norito::encode_canonical(&tuple).ok()?).ok()?;
    for n in <[u8; 32]>::from(fingerprint) {
        println!("{n}");
    }
    Some(())
}

/// Re-sign the complete stock instruction stream, altering only explicit Sumeragi parameters.
pub fn fixtures(path: &Path, out: &Path) -> Option<()> {
    use iroha_crypto::{Algorithm, KeyPair};
    use iroha_data_model::{
        block::{BlockHeader, builder::BlockBuilder},
        prelude::{AccountId, InstructionBox},
        transaction::{FeePaymentIntent, TransactionBuilder},
    };
    let original = decode_framed_signed_block(&fs::read(path).ok()?).ok()?;
    let signer = KeyPair::from_seed(vec![37; 32], Algorithm::Ed25519);
    for name in [
        "copy",
        "repeat",
        "missing",
        "clock",
        "retry",
        "capacity",
        "valid-edit",
    ] {
        let mut block =
            BlockBuilder::new(BlockHeader::new(1.try_into().ok()?, None, None, 1000, 0));
        for (i, tx) in original.external_transactions().enumerate() {
            let Executable::Instructions(ins) = tx.instructions() else {
                return None;
            };
            let mut ops: Vec<InstructionBox> = Vec::new();
            for op in ins {
                if let Some(set) = op.as_any().downcast_ref::<SetParameter>()
                    && let Parameter::Sumeragi(param) = set.inner()
                {
                    match (name, param) {
                        ("repeat", SumeragiParameter::DemotionWindow(_)) => ops.push(op.clone()),
                        ("missing", SumeragiParameter::MaxClockDriftMs(_)) => continue,
                        ("clock", SumeragiParameter::MaxClockDriftMs(_)) => {
                            ops.push(
                                SetParameter::new(Parameter::Sumeragi(
                                    SumeragiParameter::MaxClockDriftMs(60001),
                                ))
                                .into(),
                            );
                            continue;
                        }
                        ("retry", SumeragiParameter::PayloadRetryIntervalMs(_)) => {
                            ops.push(
                                SetParameter::new(Parameter::Sumeragi(
                                    SumeragiParameter::PayloadRetryIntervalMs(
                                        1.try_into().unwrap(),
                                    ),
                                ))
                                .into(),
                            );
                            continue;
                        }
                        ("capacity", SumeragiParameter::MaxBlockBytes(_)) => {
                            ops.push(
                                SetParameter::new(Parameter::Sumeragi(
                                    SumeragiParameter::MaxBlockBytes(16777217.try_into().unwrap()),
                                ))
                                .into(),
                            );
                            continue;
                        }
                        ("valid-edit", SumeragiParameter::ExecBudgetMs(n)) => {
                            ops.push(
                                SetParameter::new(Parameter::Sumeragi(
                                    SumeragiParameter::ExecBudgetMs(
                                        (n.get() + 1).try_into().unwrap(),
                                    ),
                                ))
                                .into(),
                            );
                            continue;
                        }
                        _ => {}
                    }
                }
                ops.push(op.clone());
            }
            let mut b = TransactionBuilder::new_genesis(
                AccountId::new(signer.public_key().clone()),
                FeePaymentIntent::authority(Vec::new(), None),
            )
            .with_instructions(ops);
            b.set_creation_time(std::time::Duration::from_millis(400 + i as u64));
            block.push_transaction(b.sign(signer.private_key()));
        }
        fs::write(
            out.join(format!("config-{name}")),
            block
                .build_with_signature(0, signer.private_key())
                .encode_wire()
                .ok()?,
        )
        .ok()?;
    }
    Some(())
}
