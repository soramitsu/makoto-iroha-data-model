//! Read original typed handshake metadata, and author signed selection controls with Rust Iroha.
mod election;
mod native_config;
use iroha_crypto::{Algorithm, KeyPair};
use iroha_data_model::{
    block::{
        BlockHeader, builder::BlockBuilder, consensus::SumeragiRootScope,
        decode_framed_signed_block,
    },
    isi::{SetParameter, set_instruction_registry},
    parameter::{
        Parameter,
        system::{ConsensusHandshakeMetadata, ConsensusMode, consensus_metadata},
    },
    prelude::AccountId,
    sumeragi_finality::signed_genesis_consensus_metadata,
    transaction::{Executable, FeePaymentIntent, TransactionBuilder},
};
use std::{env, fs, path::Path, process::ExitCode};

fn selected(mode: &str, path: &Path) -> Option<ConsensusHandshakeMetadata> {
    let data = fs::read(path).ok()?;
    let m: ConsensusHandshakeMetadata = if mode == "json" {
        norito::json::from_slice(&data).ok()?
    } else {
        let b = decode_framed_signed_block(&data).ok()?;
        if !b.header().is_genesis() {
            return None;
        }
        signed_genesis_consensus_metadata(&b).ok()?
    };
    m.validate().ok()?;
    Some(m)
}
fn fixtures(template: &Path, out: &Path) -> Option<()> {
    let bytes = fs::read(template).ok()?;
    let b = decode_framed_signed_block(&bytes).ok()?;
    let original = b
        .external_transactions()
        .filter_map(|tx| {
            if let Executable::Instructions(ins) = tx.instructions() {
                Some(ins)
            } else {
                None
            }
        })
        .flatten()
        .filter_map(|op| op.as_any().downcast_ref::<SetParameter>())
        .find_map(|set| {
            if let Parameter::Custom(p) = set.inner()
                && *p.id() == consensus_metadata::handshake_meta_id()
            {
                Some(p.clone())
            } else {
                None
            }
        })?;
    fs::write(out.join("metadata.json"), original.payload().get()).ok()?;
    let signer = KeyPair::from_seed(vec![193; 32], Algorithm::Ed25519);
    // 0 is a foreign custom parameter containing the exact same JSON; 1 is the signed metadata owner.
    for (name, groups) in [
        ("one", vec![vec![1]]),
        ("foreign", vec![vec![0]]),
        ("two", vec![vec![1, 1]]),
        ("separate", vec![vec![1], vec![1]]),
        ("preceded", vec![vec![0], vec![1]]),
        ("followed", vec![vec![1, 0]]),
    ] {
        let mut builder =
            BlockBuilder::new(BlockHeader::new(1.try_into().ok()?, None, None, 1000, 0));
        for (i, group) in groups.into_iter().enumerate() {
            let ops = group.into_iter().map(|v| {
                let mut p = original.clone();
                if v == 0 {
                    p.id = "not_handshake".parse().unwrap();
                }
                SetParameter::new(Parameter::Custom(p))
            });
            let mut tx = TransactionBuilder::new_genesis(
                AccountId::new(signer.public_key().clone()),
                FeePaymentIntent::authority(Vec::new(), None),
            )
            .with_instructions(ops);
            tx.set_creation_time(std::time::Duration::from_millis(400 + i as u64));
            builder.push_transaction(tx.sign(signer.private_key()));
        }
        fs::write(
            out.join(name),
            builder
                .build_with_signature(0, signer.private_key())
                .encode_wire()
                .ok()?,
        )
        .ok()?;
    }
    Some(())
}
fn run() -> Option<()> {
    set_instruction_registry(iroha_data_model::instruction_registry::default());
    let args: Vec<_> = env::args().collect();
    let path = Path::new(args.get(2)?);
    if args[1] == "config-fixtures" {
        return native_config::fixtures(path, Path::new(args.get(3)?));
    }
    if args[1] == "config" {
        return native_config::read(path, Path::new(args.get(3)?), Path::new(args.get(4)?));
    }
    if args[1] == "election-fixtures" {
        return election::fixtures(path, Path::new(args.get(3)?));
    }
    if args[1] == "policy" || args[1] == "state" {
        return election::read(&args[1], path);
    }
    if args[1] == "fixtures" {
        return fixtures(path, Path::new(args.get(3)?));
    }
    let m = selected(&args[1], path)?;
    let ctx = m.sumeragi_context;
    let l = ctx.da_layout;
    let (id, parent) = match ctx.root_scope {
        SumeragiRootScope::Global => (0, [0u8; 32]),
        SumeragiRootScope::Dataspace {
            parent_network_id,
            dataspace_id,
        } => (dataspace_id.as_u64(), *parent_network_id.as_bytes()),
    };
    for n in [
        u64::from(matches!(ConsensusMode::from(m.mode), ConsensusMode::Npos)),
        m.block_cadence_ms.get(),
        u64::from(m.wire_protocol_version),
        u64::from(l.chunk_size_bytes),
        u64::from(l.data_shards),
        u64::from(l.parity_shards),
        l.max_payload_size_bytes,
        u64::from(l.max_chunk_count),
        id,
    ] {
        println!("{n}");
    }
    for h in [
        m.consensus_fingerprint.into_bytes(),
        ctx.nexus_amx_context_hash,
        ctx.execution_policy_hash,
        parent,
    ] {
        for n in h {
            println!("{n}");
        }
    }
    Some(())
}
fn main() -> ExitCode {
    if run().is_some() {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(2)
    }
}
