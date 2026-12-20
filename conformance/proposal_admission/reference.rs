//! Emit ordinary signed proposals and the result of Rust's local certified-chain worker.
use iroha_core::{
    state::{World, WorldReadOnly},
    sumeragi::{
        payload,
        test_chain::{CertifiedTestChain, TestChainConfig},
    },
};
use iroha_crypto::{Algorithm, KeyPair};
use iroha_data_model::{
    Level,
    parameter::system::{BlockParameter, TransactionParameter},
    prelude::*,
    transaction::{FeePaymentIntent, TransactionEntrypoint},
};
use std::{
    error::Error,
    fs,
    io::Write,
    num::{NonZeroU32, NonZeroU64},
    path::PathBuf,
    time::Duration,
};

fn main() -> Result<(), Box<dyn Error>> {
    let dir = PathBuf::from(
        std::env::args_os()
            .nth(1)
            .ok_or("expected output directory")?,
    );
    let key = KeyPair::from_seed(vec![42; 32], Algorithm::Ed25519);
    let account = AccountId::new(key.public_key().clone());
    let mut cfg = TestChainConfig::new(World::new(), 1000);
    cfg.clock_bootstrap_in_genesis = true;
    cfg.genesis_parameters.extend([
        Parameter::Block(BlockParameter::MaxTransactions(NonZeroU64::new(2).unwrap())),
        Parameter::Transaction(TransactionParameter::MaxInstructions(
            NonZeroU64::new(16).unwrap(),
        )),
    ]);
    cfg.genesis_instructions
        .push(Register::account(Account::new(account.clone())).into());
    let mut chain = CertifiedTestChain::start(cfg).map_err(|e| format!("{e:?}"))?;
    let network = chain.network_id();
    let params = chain.state().world_view().parameters().clone();
    let maximum = params.transaction().max_time_to_live_ms().get();
    let mut manifest = fs::File::create(dir.join("expected.tsv"))?;
    let make = |created: u64, ttl: u64, nonce: u32| {
        let mut t = TransactionBuilder::new(
            network,
            account.clone(),
            FeePaymentIntent::authority(Vec::new(), None),
        )
        .with_instructions([Log::new(Level::INFO, "ordinary".to_owned())]);
        t.set_creation_time(Duration::from_millis(created));
        t.set_ttl(Duration::from_millis(ttl));
        t.set_nonce(NonZeroU32::new(nonce).unwrap());
        t.try_sign(key.private_key())
    };
    let start = u64::try_from(chain.genesis().header().creation_time().as_millis())?;
    let template = chain.proposal(None, vec![make(start, maximum, 1)?]);
    let block = u64::try_from(template.header().creation_time().as_millis())?;
    let short = make(block - 1, 1, 1)?;
    let a = make(block - 5, maximum, 2)?;
    let b = make(block - 5, maximum, 3)?;
    let bounded = make(block - 8, 8, 4)?;
    let excess = make(block - 1, maximum + 1, 5)?;
    let expired = make(block - 9, 8, 6)?;
    let equal = make(block, maximum, 7)?;
    let future = make(block + 1, maximum, 8)?;
    let make_logs = |count: usize, bytes: usize, nonce: u32| {
        let mut t = TransactionBuilder::new(
            network,
            account.clone(),
            FeePaymentIntent::authority(Vec::new(), None),
        )
        .with_instructions(
            (0..count)
                .map(|_| Log::new(Level::INFO, "x".repeat(bytes)))
                .collect::<Vec<_>>(),
        );
        t.set_creation_time(Duration::from_millis(block - 1));
        t.set_ttl(Duration::from_millis(maximum));
        t.set_nonce(NonZeroU32::new(nonce).unwrap());
        t.try_sign(key.private_key())
    };
    let candidates = [
        (
            "too_many_inputs",
            vec![a.clone(), b.clone(), make(block - 5, maximum, 51)?],
            false,
        ),
        ("instruction_limit", vec![make_logs(16, 1, 52)?], true),
        ("too_many_instructions", vec![make_logs(17, 1, 53)?], false),
        ("signed_frame_exact", vec![a.clone()], true),
        ("signed_frame_too_large", vec![a.clone()], false),
        ("least_ttl", vec![short], true),
        ("at_expiry", vec![bounded], true),
        ("distinct_nonce", vec![b.clone(), a.clone()], true),
        ("missing_routes", vec![a.clone()], false),
        ("different_route_input", vec![a.clone()], false),
        ("different_plan", vec![a.clone()], false),
        ("reversed_routes", vec![a.clone(), b.clone()], false),
        ("duplicate", vec![a.clone(), a.clone()], false),
        ("nonadjacent_duplicate", vec![a.clone(), b, a], false),
        ("governed_ttl_exceeded", vec![excess], false),
        ("one_ms_expired", vec![expired], false),
        ("equal_creation", vec![equal], false),
        ("later_creation", vec![future], false),
    ];
    fs::write(
        dir.join("parameters.bare"),
        norito::codec::encode_adaptive(&params),
    )?;
    for (name, txs, expected) in candidates {
        let mut hashes: Vec<[u8; 32]> = txs.iter().map(|t| *t.hash().as_ref()).collect();
        hashes.sort_unstable();
        let frame_case = if name.starts_with("signed_frame_") {
            let signed = txs[0].clone();
            let size = u64::try_from(norito::to_bytes(&signed)?.len())?;
            let mut local = (*params).clone();
            let cap = if name == "signed_frame_exact" {
                size
            } else {
                size - 1
            };
            local.set_parameter(Parameter::Transaction(TransactionParameter::MaxTxBytes(
                NonZeroU64::new(cap).unwrap(),
            )))?;
            let (_clock, source) =
                iroha_primitives::time::TimeSource::new_mock(Duration::from_millis(block));
            let policy =
                iroha_data_model::crypto_admission_policy::CryptoAdmissionPolicyV1::new(vec![
                    Algorithm::Ed25519,
                ])?;
            let admitted = iroha_core::tx::AcceptedTransaction::accept_with_time_source(
                signed,
                &network,
                Duration::ZERO,
                local.transaction(),
                &policy,
                &source,
            )
            .is_ok();
            fs::write(
                dir.join(format!("{name}.parameters.bare")),
                norito::codec::encode_adaptive(&local),
            )?;
            Some(admitted)
        } else {
            None
        };
        let entries: Vec<_> = txs
            .into_iter()
            .map(TransactionEntrypoint::External)
            .collect();
        let mut proposal = template.clone();
        let mut context = template
            .execution_context()
            .cloned()
            .ok_or("missing route context")?;
        let route = context.external[0].clone();
        context.external = entries
            .iter()
            .map(|e| {
                let mut r = route.clone();
                r.entrypoint_hash = e.hash();
                r
            })
            .collect();
        match name {
            "different_route_input" => {
                context.external[0].entrypoint_hash =
                    template.external_entrypoints_slice()[0].hash()
            }
            "different_plan" => {
                context.external[0].routing_plan_digest = iroha_crypto::Hash::new(b"another plan")
            }
            "reversed_routes" => context.external.reverse(),
            _ => {}
        }
        proposal.set_external_entrypoints(entries);
        proposal.set_execution_context((name != "missing_routes").then_some(context));
        fs::write(dir.join(format!("{name}.nrt")), payload::encode(&proposal)?)?;
        fs::write(dir.join(format!("{name}.hashes")), hashes.as_flattened())?;
        if let Some(accepted) = frame_case {
            assert_eq!(accepted, expected, "{name}");
            writeln!(manifest, "{name}\t{}\t{block}", u8::from(accepted))?;
            continue;
        }
        let result = chain.begin_proposal(proposal, Default::default());
        let reason = result.as_ref().err().map_or("accepted", String::as_str);
        eprintln!("{name} {reason}");
        assert_eq!(result.is_ok(), expected, "{name} {reason}");
        writeln!(manifest, "{name}\t{}\t{block}", u8::from(result.is_ok()))?;
    }
    // The first non-genesis proposal has no parent service. Publish it to
    // exercise the real quorum certificate in the next ordinary proposal.
    assert_eq!(chain.commit(vec![make(start, maximum, 1)?]), [true]);
    let tx = make(block, maximum, 61)?;
    let hash = *tx.hash().as_ref();
    let next = chain.proposal(None, vec![tx]);
    assert!(next.npos_consensus_effects().is_some());
    let time = u64::try_from(next.header().creation_time().as_millis())?;
    for (name, expected) in [("parent_service", true), ("missing_parent_service", false)] {
        let mut proposal = next.clone();
        if !expected {
            proposal.set_npos_consensus_effects(None);
        }
        fs::write(dir.join(format!("{name}.nrt")), payload::encode(&proposal)?)?;
        fs::write(dir.join(format!("{name}.hashes")), hash)?;
        let result = chain.begin_proposal(proposal, Default::default());
        let reason = result.as_ref().err().map_or("accepted", String::as_str);
        eprintln!("{name} {reason}");
        assert_eq!(result.is_ok(), expected, "{name} {reason}");
        writeln!(manifest, "{name}\t{}\t{time}", u8::from(result.is_ok()))?;
    }
    fs::write(dir.join("network"), network.as_bytes())?;
    Ok(())
}
