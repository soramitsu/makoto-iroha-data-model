//! Compare local membership against a certified genesis and production successor blocks.
use iroha_allocation::AllocationBudget;
use iroha_core::{
    state::{TransactionsReadOnly, World},
    sumeragi::test_chain::{CertifiedTestChain, Signers, TestChainConfig},
};
use iroha_crypto::{Algorithm, Hash, KeyPair, MerkleMap};
use iroha_data_model::{Level, prelude::*};
use std::{error::Error, fs::File, io::Write, path::PathBuf};

type Result<T> = std::result::Result<T, Box<dyn Error>>;

struct History {
    output: File,
    map: MerkleMap,
    tip: Hash,
}
impl History {
    fn observe(&mut self, height: u64, hashes: &[Hash], accepted: bool) -> Result<()> {
        let prior = self.map.root();
        let mut next = self.map.clone();
        let value = Hash::new_from_chunks(&[
            b"iroha:transaction-membership:height:v1\0",
            &height.to_le_bytes(),
        ]);
        let mut fresh = true;
        for hash in hashes {
            let key =
                Hash::new_from_chunks(&[b"iroha:transaction-membership:key:v1\0", hash.as_ref()]);
            if next.get(&key).is_some() {
                fresh = false;
                break;
            }
            assert!(next.replace(key, None, Some(value))?);
        }
        assert_eq!(fresh, accepted);
        if accepted {
            self.map = next;
            self.tip = Hash::new_from_chunks(&[
                b"iroha:transaction-membership:root:v1\0",
                &height.to_le_bytes(),
                self.map.root().as_ref(),
                prior.as_ref(),
            ]);
        }
        self.output.write_all(&[u8::from(accepted)])?;
        self.output.write_all(&height.to_le_bytes())?;
        self.output
            .write_all(&(hashes.len() as u64).to_le_bytes())?;
        for h in hashes {
            self.output.write_all(h.as_ref())?;
        }
        self.output.write_all(self.tip.as_ref())?;
        Ok(())
    }
}
fn main() -> Result<()> {
    let path = PathBuf::from(std::env::args_os().nth(1).ok_or("expected vector file")?);
    let key = KeyPair::from_seed(vec![42; 32], Algorithm::Ed25519);
    let account = AccountId::new(key.public_key().clone());
    let mut cfg = TestChainConfig::new(World::new(), 1000);
    cfg.clock_bootstrap_in_genesis = true;
    cfg.genesis_instructions
        .push(Register::account(Account::new(account.clone())).into());
    let mut chain = CertifiedTestChain::start(cfg).map_err(|e| format!("{e:?}"))?;
    let mut file = File::create(path)?;
    file.write_all(chain.network_id().as_bytes())?;
    let genesis = chain.genesis().canonical_wire()?.into_vec();
    file.write_all(&(genesis.len() as u64).to_le_bytes())?;
    file.write_all(genesis.as_ref())?;
    let mut hist = History {
        output: file,
        map: MerkleMap::new(&AllocationBudget::new(1 << 25)),
        tip: Hash::new([]),
    };
    let record = |c: &CertifiedTestChain, h: u64| -> Result<Vec<Hash>> {
        let committed = c.committed(h);
        let view = c.state().view();
        committed
            .block()
            .network_input_hashes()
            .map(|k| {
                let recorded = view
                    .transactions
                    .get(&k)
                    .ok_or("missing stock membership")?;
                assert_eq!(recorded.get() as u64, h);
                Ok(Hash::from(k))
            })
            .collect()
    };
    hist.observe(1, &record(&chain, 1)?, true)?;
    let created = u64::try_from(chain.genesis().header().creation_time().as_millis())? + 1;
    let log = chain.sign(
        &key,
        [Log::new(Level::INFO, "present".into()).into()],
        created,
    );
    let mut uuid = [5u8; 16];
    uuid[6] = 0x40;
    uuid[8] = 0x80;
    let absent = AssetId::new(AssetDefinitionId::from_uuid_bytes(uuid)?, account.clone());
    let failed = chain.sign(&key, [Burn::asset_quantity(3u32, absent).into()], created);
    let verdicts = chain.commit(vec![log.clone(), failed.clone()]);
    assert_eq!(verdicts, [true, false]);
    hist.observe(2, &record(&chain, 2)?, true)?;
    for tx in [log, failed] {
        let hash = Hash::from(tx.hash());
        let proposal = chain.proposal(None, vec![tx]);
        let rejected = chain.begin_proposal(proposal, Default::default()).is_err();
        assert!(rejected);
        hist.observe(3, &[hash], false)?;
    }
    let next: Vec<_> = (0..9)
        .map(|i| {
            chain.sign(
                &key,
                [Log::new(Level::INFO, format!("fresh {i}")).into()],
                created,
            )
        })
        .collect();
    let proposal = chain.proposal(None, next);
    let mut execution = chain.begin_proposal(proposal, Default::default())?;
    let committed = execution.publish(Signers::Quorum)?;
    drop(execution);
    assert_eq!(committed.block().network_entrypoint_count(), 9);
    hist.observe(3, &record(&chain, 3)?, true)?;
    println!(
        "Certified genesis and two successors matched the Rust membership store. H3 refused repeat inclusion of both H2 execution outcomes."
    );
    Ok(())
}
