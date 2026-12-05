//! Produce stock signed transactions and the exact selected VerifyProof bytes and authority.
use iroha_crypto::{Algorithm, Hash, HashOf, KeyPair};
use iroha_data_model::{
    Level, NetworkId,
    account::AccountId,
    block::BlockHeader,
    isi::{InstructionBox, Log, set_instruction_registry, zk::VerifyProof},
    proof::{ProofAttachment, ProofBox, VerifyingKeyId},
    transaction::{
        Executable, SignedTransaction, TransactionBuilder, TransactionDomain,
        signed::FeePaymentIntent,
    },
};
use std::{
    fs,
    io::{self, Write},
    path::PathBuf,
};
fn pin(byte: u8) -> NetworkId {
    NetworkId::from_genesis_hash(HashOf::<BlockHeader>::from_untyped_unchecked(
        Hash::prehashed([byte; 32]),
    ))
}
fn bare(frame: &[u8]) -> &[u8] {
    let size = u64::from_le_bytes(frame[23..31].try_into().unwrap()) as usize;
    &frame[frame.len() - size..]
}
fn size(w: &mut impl Write, n: usize) -> io::Result<()> {
    w.write_all(&u32::try_from(n).unwrap().to_le_bytes())
}
fn emit(
    w: &mut impl Write,
    frame: &[u8],
    network: NetworkId,
    index: usize,
) -> Result<(), Box<dyn std::error::Error>> {
    let expected = (|| {
        let tx = norito::decode_canonical::<SignedTransaction>(frame).ok()?;
        if tx.payload().domain() != &TransactionDomain::Network(network)
            || tx.verify_signature().is_err()
        {
            return None;
        }
        let Executable::Instructions(instructions) = tx.instructions() else {
            return None;
        };
        let target = instructions
            .get(index)?
            .as_any()
            .downcast_ref::<VerifyProof>()?;
        Some((
            instructions.len(),
            u64::try_from(tx.creation_time().as_millis()).unwrap(),
            norito::encode_canonical(tx.authority()).unwrap(),
            norito::encode_canonical(target).unwrap(),
        ))
    })();
    size(w, frame.len())?;
    w.write_all(frame)?;
    w.write_all(network.as_bytes())?;
    w.write_all(&[index as u8])?;
    if let Some((n, creation_time_ms, auth, action)) = expected {
        w.write_all(&[1, n as u8])?;
        w.write_all(&creation_time_ms.to_le_bytes())?;
        for v in [bare(&auth), bare(&action)] {
            size(w, v.len())?;
            w.write_all(v)?;
        }
    } else {
        w.write_all(&[0])?;
    }
    Ok(())
}
fn main() -> Result<(), Box<dyn std::error::Error>> {
    set_instruction_registry(iroha_data_model::instruction_registry::default());
    let dir = PathBuf::from(std::env::args_os().nth(1).unwrap());
    let mut w = io::BufWriter::new(io::stdout().lock());
    for (a, alg) in [Algorithm::Ed25519, Algorithm::Secp256k1, Algorithm::Sm2]
        .into_iter()
        .enumerate()
    {
        let pair = KeyPair::from_seed(vec![0x31 + a as u8; 32], alg);
        for (i, name) in ["transfer", "full", "change", "authorization", "usage"]
            .into_iter()
            .enumerate()
        {
            let raw = fs::read(dir.join(format!("{name}.envelope")))?;
            let label = "pipa-r/pasta";
            let mut attach = ProofAttachment::new_ref(
                label.into(),
                ProofBox::new(label.into(), raw),
                VerifyingKeyId::new(label, name),
            );
            if i % 2 == 1 {
                attach.vk_commitment = Some([42; 32]);
            }
            if i % 3 == 2 {
                attach.envelope_hash = Some(Hash::new(&attach.proof.bytes).into());
            }
            if i == 1 || i == 4 {
                attach.lane_privacy = Some(
                    iroha_data_model::nexus::LanePrivacyProof::merkle_from_raw_path(
                        iroha_crypto::privacy::LaneCommitmentId::new(611),
                        [23; 32],
                        2,
                        vec![Some([1; 32]), Some([3; 32])],
                    )?,
                );
            }
            let verify: InstructionBox = VerifyProof::new(attach.clone()).into();
            let ordinary: InstructionBox =
                Log::new(Level::INFO, "ordinary instruction".into()).into();
            let mut builder = TransactionBuilder::new(
                pin(0x41),
                AccountId::new(pair.public_key().clone()),
                FeePaymentIntent::authority(Vec::new(), None),
            );
            let creation_ms = [0, 1, 0x1234_5678_9abc_def0, u64::MAX - 1, u64::MAX][i];
            builder.set_creation_time(std::time::Duration::from_millis(creation_ms));
            let tx = builder
                .with_instructions([ordinary.clone(), verify.clone(), ordinary, verify])
                .sign(pair.private_key());
            let frame = norito::encode_canonical(&tx)?;
            for index in 0..5 {
                emit(&mut w, &frame, pin(0x41), index)?;
            }
            emit(&mut w, &frame, pin(0x43), 1)?;
            emit(&mut w, &frame[..frame.len() - 1], pin(0x41), 1)?;
            let mut wrong = frame.clone();
            wrong[6] ^= 1;
            emit(&mut w, &wrong, pin(0x41), 1)?;
            let mut payload = bare(&frame).to_vec();
            payload[7] ^= 1;
            let false_sig = norito::core::frame_bare_with_header_flags::<SignedTransaction>(
                &payload, frame[39],
            )?;
            emit(&mut w, &false_sig, pin(0x41), 1)?;
            for change in 0..7 {
                let mut invalid = attach.clone();
                match change {
                    0 => invalid.envelope_hash = Some([33; 32]),
                    1 => invalid.vk_commitment = Some([0; 32]),
                    2 => invalid.vk_ref.backend = "pipa-r/pasta/other".into(),
                    depth => {
                        let good = Some(HashOf::from_untyped_unchecked(Hash::prehashed([59; 32])));
                        let (index, path) = match depth {
                            3 => (0, vec![]),
                            4 => (0, vec![None]),
                            5 => (4, vec![good, good]),
                            _ => (0, vec![good; 256]),
                        };
                        invalid.lane_privacy = Some(iroha_data_model::nexus::LanePrivacyProof {
                            commitment_id: iroha_crypto::privacy::LaneCommitmentId::new(611),
                            witness: iroha_data_model::nexus::LanePrivacyWitness::Merkle(
                                iroha_data_model::nexus::LanePrivacyMerkleWitness {
                                    leaf: [23; 32],
                                    proof: iroha_crypto::MerkleProof::from_audit_path(index, path),
                                },
                            ),
                        });
                    }
                }
                let mut builder = TransactionBuilder::new(
                    pin(0x41),
                    AccountId::new(pair.public_key().clone()),
                    FeePaymentIntent::authority(Vec::new(), None),
                );
                builder.set_creation_time(std::time::Duration::from_millis(2));
                let signed = builder
                    .with_instructions([VerifyProof::new(invalid)])
                    .sign(pair.private_key());
                emit(&mut w, &norito::encode_canonical(&signed)?, pin(0x41), 0)?;
            }
        }
    }
    Ok(())
}
