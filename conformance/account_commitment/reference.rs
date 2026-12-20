//! Generate accepted and refused values from Rust's actual codecs and verifier.
//! The first byte selects the check. Each record is prefixed by a u16 length.
use iroha_crypto::{Algorithm, Hash, HashOf, KeyPair};
use iroha_data_model::{
    Level, NetworkId,
    account::{AccountId, AccountIdBytes, AuthorityWitness},
    block::{BlockHeader, SignedBlock},
    isi::{InstructionBox, Log, set_instruction_registry},
    transaction::{
        FeePaymentIntent, SignedTransaction, TransactionEntrypoint, signed::TransactionBuilder,
    },
};
use iroha_version::codec::DecodeVersioned;
use norito::{
    codec::{decode_bare_with_layout as decode, encode_bare_with_layout as encode},
    core::WireLayout::{self, Compact, Dense, Fixed},
};
use std::io::{self, Write};

fn emit(mode: u8, prefix: &[u8], value: &[u8], accepted: bool) {
    let mut out = io::stdout().lock();
    let n = u16::try_from(prefix.len() + value.len() + 1).unwrap();
    out.write_all(&n.to_le_bytes()).unwrap();
    out.write_all(&[mode]).unwrap();
    out.write_all(prefix).unwrap();
    out.write_all(value).unwrap();
    eprintln!("{}", u8::from(accepted));
}

fn account(raw: &[u8], mode: u8, layout: WireLayout) {
    let bytes = encode(&raw.to_vec(), layout).unwrap();
    let expected = decode::<AccountId>(&bytes, layout);
    assert_eq!(expected.is_ok(), AccountIdBytes::parse(raw).is_ok());
    emit(mode, &[], &bytes, expected.is_ok());
    for wire in [
        &bytes[..bytes.len() - 1],
        &[bytes.as_slice(), &[0]].concat(),
    ] {
        emit(mode, &[], wire, decode::<AccountId>(wire, layout).is_ok());
    }
}

fn binding(id: &AccountId, mode: u8, layout: WireLayout, wire: &[u8]) {
    let ok = decode::<AuthorityWitness>(wire, layout)
        .is_ok_and(|w| w.check_structure().is_ok() && w.binds(id));
    emit(mode, id.id_bytes().as_bytes(), wire, ok);
}

fn witness(algorithm: Algorithm, key: &[u8]) {
    let value = AuthorityWitness::single(algorithm, key.to_vec());
    // Even a wrong-length key has a hash. W3 must still refuse it before W4.
    let id = AccountId::from_id_bytes(value.commitment_id_bytes().unwrap());
    for (mode, layout) in [(4, Fixed), (5, Compact), (6, Dense)] {
        let mut bytes = encode(&value, layout).unwrap();
        binding(&id, mode, layout, &bytes);
        binding(&id, mode, layout, &bytes[..bytes.len() - 1]);
        *bytes.last_mut().unwrap() ^= 1;
        binding(&id, mode, layout, &bytes);
        bytes.push(0);
        binding(&id, mode, layout, &bytes);
    }
}

fn sequence(network: &NetworkId, body: &[u8]) {
    let tx = decode::<Vec<TransactionEntrypoint>>(body, Compact)
        .ok()
        .and_then(|entries| match entries.as_slice() {
            [TransactionEntrypoint::External(tx)]
                if tx.network_id() == Some(network) && tx.verify_signature().is_ok() =>
            {
                iroha_crypto::MerkleTree::root_from_typed_leaves(
                    entries.iter().map(TransactionEntrypoint::hash),
                )
            }
            _ => None,
        });
    let mut prefix = network.as_bytes().to_vec();
    let mut root = [0u8; 32];
    if let Some(hash) = &tx {
        root = *hash.as_ref();
    }
    prefix.extend_from_slice(&root);
    emit(10, &prefix, body, tx.is_some());
}

fn framed(mode: u8, network: &NetworkId, bytes: &[u8]) {
    let tx = match mode {
        12 => norito::decode_from_bytes::<SignedTransaction>(bytes).ok(),
        13 => SignedTransaction::decode_all_versioned(bytes).ok(),
        14 => TransactionEntrypoint::decode_all_versioned(bytes)
            .ok()
            .and_then(|entry| match entry {
                TransactionEntrypoint::External(tx) => Some(tx),
                _ => None,
            }),
        _ => unreachable!(),
    }
    .filter(|tx| tx.network_id() == Some(network) && tx.verify_signature().is_ok());
    let mut prefix = network.as_bytes().to_vec();
    let mut root = [0u8; 32];
    if let Some(signed) = &tx {
        root = *signed.hash_as_entrypoint().as_ref();
    }
    prefix.extend_from_slice(&root);
    emit(mode, &prefix, bytes, tx.is_some());
}

fn transaction(network: &NetworkId, body: &[u8]) {
    let tx = decode::<SignedTransaction>(body, Compact)
        .ok()
        .filter(|tx| tx.network_id() == Some(network) && tx.verify_signature().is_ok());
    let mut prefix = network.as_bytes().to_vec();
    let mut root = [0u8; 32];
    if let Some(signed) = &tx {
        root = *signed.hash_as_entrypoint().as_ref();
    }
    prefix.extend_from_slice(&root);
    emit(7, &prefix, body, tx.is_some());
}

fn block(mode: u8, network: &[u8; 32], wire: &[u8]) -> bool {
    let decoded = wire
        .strip_prefix(&[1])
        .and_then(|bytes| norito::decode_canonical::<SignedBlock>(bytes).ok())
        .filter(|block| {
            block.external_transactions().all(|tx| {
                let valid_domain = match tx.network_id() {
                    Some(id) => mode == 8 && id.as_bytes() == network,
                    None => mode == 9,
                };
                valid_domain && tx.verify_signature().is_ok()
            })
        });
    let mut prefix = network.to_vec();
    let mut digest = [0u8; 32];
    if let Some(original) = &decoded {
        digest = *original.hash().as_ref();
    }
    prefix.extend_from_slice(&digest);
    emit(mode, &prefix, wire, decoded.is_some());
    decoded.is_some()
}

fn main() {
    set_instruction_registry(iroha_data_model::instruction_registry::default());
    for (mode, layout) in [(1, Fixed), (2, Compact), (3, Dense)] {
        for h in [0, 2, 4, 5, 6, 10, 12, 20, 28, 36] {
            for curve in [0, 1, 6, 255] {
                let mut raw = [0u8; 51];
                raw[0] = h;
                raw[1] = curve;
                for len in [0, 1, 49, 50, 51] {
                    account(&raw[..len], mode, layout);
                }
            }
        }
    }
    for (alg, size) in Algorithm::ALL
        .iter()
        .zip([32, 33, 48, 96, 1952, 64, 64, 64, 128, 128, 67, 2592, 1312])
    {
        if *alg != Algorithm::Sm2 {
            for n in [size - 1, size, size + 1] {
                witness(*alg, &vec![0x42; n]);
            }
        }
    }
    for leading in [0, 2, 3, 4] {
        let mut key = [0x42; 33];
        key[0] = leading;
        witness(Algorithm::Secp256k1, &key);
    }
    for n in [0u16, 188, 189, 8191, 8192] {
        let mut key = n.to_be_bytes().to_vec();
        key.extend(vec![b'a'; usize::from(n)]);
        key.push(4);
        key.extend([0x44; 64]);
        witness(Algorithm::Sm2, &key);
        key[2 + usize::from(n)] = 3;
        witness(Algorithm::Sm2, &key);
        if n > 0 {
            key[2 + usize::from(n)] = 4;
            key[2] = 0xff;
            witness(Algorithm::Sm2, &key);
        }
    }
    let network = |b| {
        NetworkId::from_genesis_hash(HashOf::<BlockHeader>::from_untyped_unchecked(Hash::new([
            b,
        ])))
    };
    let identities = [(4, 1, 1), (4, 1, 2), (4, 255, 0), (12, 0, 0), (20, 0, 0)].map(
        |(class, curve, suffix)| {
            let mut raw = [0; 50];
            raw[0] = class;
            raw[1] = curve;
            raw[49] = suffix;
            AccountId::from_id_bytes(AccountIdBytes::parse(&raw).unwrap())
        },
    );
    for a in &identities {
        for b in &identities {
            emit(
                11,
                &encode(a, Compact).unwrap(),
                &encode(b, Compact).unwrap(),
                a < b,
            );
        }
    }
    let mut signers = vec![];
    for alg in [Algorithm::Ed25519, Algorithm::Secp256k1, Algorithm::Sm2] {
        signers.push(KeyPair::try_from_seed(vec![0x17; 32], alg).expect("full crypto build"));
    }
    for id in [String::new(), "署名者-é".into(), "z".repeat(8191)] {
        let key = iroha_crypto::sm::encode_sm2_private_key_payload(&id, &[1; 32]).unwrap();
        signers.push(
            KeyPair::from_private_key(
                iroha_crypto::PrivateKey::from_bytes(Algorithm::Sm2, &key).unwrap(),
            )
            .unwrap(),
        );
    }
    for pair in signers {
        let mut builder = TransactionBuilder::new(
            network(1),
            AccountId::new(pair.public_key().clone()),
            FeePaymentIntent::authority(Vec::new(), None),
        )
        .with_instructions([InstructionBox::from(Log::new(
            Level::INFO,
            "current".to_owned(),
        ))]);
        builder.set_creation_time(std::time::Duration::from_millis(1000));
        builder.set_ttl(std::time::Duration::from_millis(100_000));
        let signed = builder.sign(pair.private_key());
        signed.verify_signature().unwrap();
        let body = encode(&signed, Compact).unwrap();
        for (mode, wire) in [
            (12, norito::to_bytes(&signed).unwrap()),
            (13, signed.encode_wire_v1().unwrap()),
            (
                14,
                TransactionEntrypoint::External(signed.clone())
                    .encode_wire_v1()
                    .unwrap(),
            ),
        ] {
            assert!(wire.ends_with(&body));
            framed(mode, &network(1), &wire);
            framed(mode, &network(3), &wire);
            framed(mode, &network(1), &wire[..wire.len() - 1]);
            for at in [0, 8, 38, wire.len() - 1] {
                let mut altered = wire.clone();
                altered[at] ^= 1;
                framed(mode, &network(1), &altered);
            }
        }
        let entries = encode(
            &vec![TransactionEntrypoint::External(signed.clone())],
            Compact,
        )
        .unwrap();
        assert!(entries.ends_with(&body));
        sequence(&network(1), &entries);
        sequence(&network(3), &entries);
        sequence(&network(1), &entries[..entries.len() - 1]);
        transaction(&network(1), &body);
        transaction(&network(3), &body);
        transaction(&network(1), &body[..body.len() - 1]);
        for at in [
            13,
            15,
            138,
            142,
            189,
            190,
            195,
            212,
            body.len() - 1,
            body.len() - 2,
        ] {
            let mut altered = body.clone();
            altered[at] ^= 1;
            transaction(&network(1), &altered);
            let mut changed = entries.clone();
            changed[entries.len() - body.len() + at] ^= 1;
            sequence(&network(1), &changed);
        }
    }

    let mut genesis = [0u8; 32];
    for (index, filename) in std::env::args_os().skip(1).enumerate() {
        let mut wire = std::fs::read(filename).unwrap();
        let mode = if index == 0 { 9 } else { 8 };
        if index == 0 {
            let first: SignedBlock = norito::decode_canonical(&wire[1..]).unwrap();
            genesis = *first.hash().as_ref();
        }
        assert!(block(mode, &genesis, &wire));
        assert!(!block(17 - mode, &genesis, &wire));
        assert!(!block(mode, &genesis, &wire[..wire.len() - 1]));
        *wire.last_mut().unwrap() ^= 1;
        assert!(!block(mode, &genesis, &wire));
    }
}
