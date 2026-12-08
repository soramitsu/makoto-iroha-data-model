//! Compare local membership against a certified genesis and production successor blocks.
use iroha_allocation::AllocationBudget;
use iroha_core::{
    state::{TransactionsReadOnly, World},
    sumeragi::test_chain::{CertifiedTestChain, Signers, TestChainConfig},
};
use iroha_crypto::{Algorithm, Hash, KeyPair, MerkleMap};
use iroha_data_model::{Level, block::decode_framed_signed_block, prelude::*};
use std::{
    error::Error,
    fs::{self, File},
    io::Write,
    path::{Path, PathBuf},
};

type Result<T> = std::result::Result<T, Box<dyn Error>>;

struct History {
    output: File,
    map: MerkleMap,
    tip: Hash,
}
impl History {
    fn observe(
        &mut self,
        height: u64,
        hashes: &[Hash],
        accepted: bool,
        block: Option<&SignedBlock>,
    ) -> Result<()> {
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
        if let Some(block) = block {
            let wire = block.canonical_wire()?.into_vec();
            let decoded = decode_framed_signed_block(&wire)?;
            assert_eq!(decoded.header().height().get(), height);
            assert_eq!(decoded.hash(), block.hash());
            assert!(decode_framed_signed_block(&wire[..wire.len() - 1]).is_err());
            self.output.write_all(decoded.hash().as_ref())?;
            self.output.write_all(&(wire.len() as u64).to_le_bytes())?;
            self.output.write_all(&wire)?;
            let mut sorted = hashes.to_vec();
            sorted.sort_by(|a, b| a.as_ref().cmp(b.as_ref()));
            for digest in sorted {
                self.output.write_all(digest.as_ref())?;
            }
        }
        Ok(())
    }
}
fn history(path: &Path, network: &[u8], genesis: &[u8]) -> Result<History> {
    let mut file = File::create(path)?;
    file.write_all(network)?;
    file.write_all(&(genesis.len() as u64).to_le_bytes())?;
    file.write_all(genesis)?;
    Ok(History {
        output: file,
        map: MerkleMap::new(&AllocationBudget::new(1 << 25)),
        tip: Hash::new([]),
    })
}

fn capture(output: &Path, dir: &Path, fresh: bool) -> Result<()> {
    iroha_data_model::isi::set_instruction_registry(
        iroha_data_model::instruction_registry::default(),
    );
    let genesis = fs::read(dir.join("genesis.wire"))?;
    let initial = decode_framed_signed_block(&genesis)?;
    let mut hist = history(output, initial.hash().as_ref(), &genesis)?;
    // A complete capture contains H2 at the top and subsequent cuts in height-N/.
    let prefix = if fresh { "fresh-height-" } else { "height-" };
    let mut last: u64 = 2;
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        if entry.file_type()?.is_dir() {
            if let Some(n) = entry
                .file_name()
                .to_str()
                .and_then(|s| s.strip_prefix(prefix))
                .and_then(|s| s.parse::<u64>().ok())
            {
                last = last.max(n);
            }
        }
    }
    let mut previous = None;
    for h in 1..=last {
        let block = if h == 1 {
            initial.clone()
        } else if fresh {
            let path = if h == 2 {
                dir.join("fresh-proposal/certified.wire")
            } else {
                dir.join(format!("{prefix}{h}/{h}.wire"))
            };
            decode_framed_signed_block(&fs::read(path)?)?
        } else {
            let folder = if h == 2 {
                dir.to_owned()
            } else {
                dir.join(format!("height-{h}"))
            };
            decode_framed_signed_block(&fs::read(folder.join("executed.wire"))?)?
        };
        if block.header().height().get() != h || block.header().prev_block_hash() != previous {
            return Err(format!("height {h} is not the next original Iroha header").into());
        }
        previous = Some(block.hash());
        let hashes: Vec<_> = block.network_input_hashes().map(Hash::from).collect();
        hist.observe(h, &hashes, true, Some(&block))?;
        let raw_hex = |v: &[u8]| v.iter().map(|b| format!("{b:02x}")).collect::<String>();
        let ids = hashes
            .iter()
            .map(|hash| raw_hex(hash.as_ref()))
            .collect::<Vec<_>>();
        println!("{h}\t{}\t{}", raw_hex(hist.tip.as_ref()), ids.join(","));
    }
    Ok(())
}

fn main() -> Result<()> {
    let mut args = std::env::args_os().skip(1);
    let path = PathBuf::from(args.next().ok_or("expected vector file")?);
    if let Some(flag) = args.next() {
        if flag != "--capture-dir" && flag != "--fresh-dir" {
            return Err("expected --capture-dir or --fresh-dir".into());
        }
        return capture(
            &path,
            &PathBuf::from(args.next().ok_or("expected captured block directory")?),
            flag == "--fresh-dir",
        );
    }
    let key = KeyPair::from_seed(vec![42; 32], Algorithm::Ed25519);
    let account = AccountId::new(key.public_key().clone());
    let mut cfg = TestChainConfig::new(World::new(), 1000);
    cfg.clock_bootstrap_in_genesis = true;
    cfg.genesis_instructions
        .push(Register::account(Account::new(account.clone())).into());
    let mut chain = CertifiedTestChain::start(cfg).map_err(|e| format!("{e:?}"))?;
    let mut hist = history(
        &path,
        chain.network_id().as_bytes(),
        &chain.genesis().canonical_wire()?.into_vec(),
    )?;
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
    hist.observe(
        1,
        &record(&chain, 1)?,
        true,
        Some(chain.committed(1).block()),
    )?;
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
    hist.observe(
        2,
        &record(&chain, 2)?,
        true,
        Some(chain.committed(2).block()),
    )?;
    for tx in [log, failed] {
        let hash = Hash::from(tx.hash());
        let proposal = chain.proposal(None, vec![tx]);
        let rejected = chain.begin_proposal(proposal, Default::default()).is_err();
        assert!(rejected);
        hist.observe(3, &[hash], false, None)?;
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
    hist.observe(
        3,
        &record(&chain, 3)?,
        true,
        Some(chain.committed(3).block()),
    )?;
    println!(
        "Certified genesis and two successors matched the Rust membership store. H3 refused repeat inclusion of both H2 execution outcomes."
    );
    Ok(())
}
