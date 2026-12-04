//! Emit the canonical Torii response from the native governed radix State owner.
use iroha_allocation::AllocationBudget;
use iroha_crypto::{Hash, HashOf};
use iroha_data_model::{
    block::BlockHeader,
    runtime::keyed_state::profile_id,
    sumeragi_finality::{
        KeyedStateRowV1, KeyedStateRowsV1,
        keyed_schema::{StateTableDirectoryV1, TableDescriptor},
        keyed_state::{KeyedStateTreeV1, StateKeyV1},
    },
};
use std::{env, fs};
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let out = std::path::PathBuf::from(env::args().nth(1).ok_or("supply directory")?);
    let directory = StateTableDirectoryV1::new(vec![
        TableDescriptor::table("world.assets", "asset-key", "amount"),
        TableDescriptor::cell("world.cell", "value"),
    ])?
    .canonical_bytes();
    let profile = profile_id().0;
    let mut hasher = blake3::Hasher::new_derive_key("iroha keyed State profile and schema v1");
    hasher.update(&profile).update(&directory);
    let schema = *hasher.finalize().as_bytes();
    let block = HashOf::<BlockHeader>::from_untyped_unchecked(Hash::prehashed([17; 32]));
    fs::write(out.join("profile"), profile)?;
    fs::write(out.join("schema"), schema)?;
    fs::write(out.join("directory"), &directory)?;
    fs::write(out.join("block"), block.as_ref())?;
    for (name, table, searched, seed) in [
        ("empty-tree", "world.assets", &b"a"[..], false),
        ("member", "world.assets", &b"abc"[..], true),
        ("absent", "world.assets", &b"abd"[..], true),
        ("empty-value", "world.assets", &b"a"[..], true),
        ("cell", "world.cell", &b""[..], true),
    ] {
        let budget = AllocationBudget::new(16 << 20);
        let mut tree = KeyedStateTreeV1::new(schema, &budget);
        if seed {
            for (t, k, v) in [
                ("world.assets", &b"a"[..], &b""[..]),
                ("world.assets", &b"abc"[..], &b"12345"[..]),
                ("world.assets", &b"z"[..], &b"xyz"[..]),
                ("world.cell", &b""[..], &b"cell"[..]),
            ] {
                tree.replace(
                    &StateKeyV1 {
                        table: t.to_owned(),
                        key: k.to_vec(),
                    },
                    Some(v),
                )?;
            }
        }
        let position = StateKeyV1 {
            table: table.to_owned(),
            key: searched.to_vec(),
        };
        let value = tree.get(&position).map(<[u8]>::to_vec);
        let witness = tree.prove(&position)?;
        assert!(witness.verify(&schema, &tree.root(), &position, value.as_deref()));
        let mut different_root = tree.root();
        different_root[0] ^= 128;
        assert!(!witness.verify(&schema, &different_root, &position, value.as_deref()));
        assert!(!witness.verify(&schema, &tree.root(), &position, Some(b"wrong original")));
        let response = KeyedStateRowsV1 {
            height: 2,
            block_hash: block,
            schema_hash: schema,
            rows: vec![KeyedStateRowV1 {
                position,
                value: value.clone(),
                witness,
            }],
        };
        let frame = norito::encode_canonical(&response)?;
        let decoded: KeyedStateRowsV1 = norito::decode_canonical(&frame)?;
        assert_eq!(norito::encode_canonical(&decoded)?, frame);
        fs::write(out.join(format!("{name}.nrt")), frame)?;
        fs::write(out.join(format!("{name}.root")), tree.root())?;
        if name == "member" {
            let mut keys: Vec<StateKeyV1> = [b"a".as_slice(), b"abc", b"abd", b"z"]
                .into_iter()
                .map(|key| StateKeyV1 {
                    table: "world.assets".into(),
                    key: key.to_vec(),
                })
                .collect();
            keys.extend((0..27).map(|n| StateKeyV1 {
                table: "world.assets".into(),
                key: format!("b{n:02}").into_bytes(),
            }));
            keys.push(StateKeyV1 {
                table: "world.cell".into(),
                key: vec![],
            });
            keys.sort_by(|a, b| (&a.table, &a.key).cmp(&(&b.table, &b.key)));
            let mut full = response.clone();
            full.rows = keys
                .into_iter()
                .map(|position| {
                    let value = tree.get(&position).map(<[u8]>::to_vec);
                    let witness = tree.prove(&position).unwrap();
                    assert!(witness.verify(&schema, &tree.root(), &position, value.as_deref()));
                    KeyedStateRowV1 {
                        position,
                        value,
                        witness,
                    }
                })
                .collect();
            fs::write(out.join("batch.nrt"), norito::encode_canonical(&full)?)?;
            full.rows.swap(29, 30);
            fs::write(
                out.join("batch-unsorted.nrt"),
                norito::encode_canonical(&full)?,
            )?;
            full.rows.swap(29, 30);
            full.rows.pop();
            fs::write(
                out.join("batch-incomplete.nrt"),
                norito::encode_canonical(&full)?,
            )?;
            full.rows.push(response.rows[0].clone());
            fs::write(
                out.join("batch-foreign.nrt"),
                norito::encode_canonical(&full)?,
            )?;

            let mut duplicate = response.clone();
            duplicate.rows.push(duplicate.rows[0].clone());
            fs::write(
                out.join("multiple.nrt"),
                norito::encode_canonical(&duplicate)?,
            )?;
            let mut missing = response.clone();
            missing.rows.clear();
            fs::write(out.join("missing.nrt"), norito::encode_canonical(&missing)?)?;
        }
    }
    Ok(())
}
