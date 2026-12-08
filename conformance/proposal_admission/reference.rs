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
    prelude::*,
    transaction::{FeePaymentIntent, TransactionEntrypoint},
};
use std::{error::Error, fs, io::Write, num::NonZeroU32, path::PathBuf, time::Duration};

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
    let candidates = [
        ("least_ttl", vec![short], true),
        ("at_expiry", vec![bounded], true),
        ("distinct_nonce", vec![b.clone(), a.clone()], true),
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
        proposal.set_external_entrypoints(entries);
        proposal.set_execution_context(Some(context));
        fs::write(dir.join(format!("{name}.nrt")), payload::encode(&proposal)?)?;
        fs::write(dir.join(format!("{name}.hashes")), hashes.as_flattened())?;
        let result = chain.begin_proposal(proposal, Default::default());
        let reason = result.as_ref().err().map_or("accepted", String::as_str);
        eprintln!("{name} {reason}");
        assert_eq!(result.is_ok(), expected, "{name} {reason}");
        writeln!(manifest, "{name}\t{}\t{block}", u8::from(result.is_ok()))?;
    }
    fs::write(dir.join("network"), network.as_bytes())?;
    Ok(())
}
