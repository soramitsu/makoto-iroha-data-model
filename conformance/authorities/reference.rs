//! Compare stock transaction verification and signed deployment selection on canonical envelopes.
use iroha_crypto::{Algorithm, Hash, HashOf, KeyPair};
use iroha_data_model::{
    Level, NetworkId,
    account::AccountId,
    block::BlockHeader,
    isi::{Log, set_instruction_registry},
    transaction::{
        SignedTransaction, TransactionBuilder, TransactionDomain, signed::FeePaymentIntent,
    },
};
use std::io::{self, Write};

fn emit(out: &mut impl Write, wire: &[u8], pin: &NetworkId) -> io::Result<()> {
    let valid = norito::decode_from_bytes::<SignedTransaction>(wire)
        .ok()
        .is_some_and(|tx| {
            tx.payload().domain() == &TransactionDomain::Network(*pin)
                && tx.verify_signature().is_ok()
        });
    out.write_all(&u16::try_from(wire.len()).unwrap().to_le_bytes())?;
    out.write_all(pin.as_bytes())?;
    out.write_all(wire)?;
    eprintln!("{}", u8::from(valid));
    Ok(())
}
fn network(v: u8) -> NetworkId {
    NetworkId::from_genesis_hash(HashOf::<BlockHeader>::from_untyped_unchecked(
        Hash::prehashed([v; 32]),
    ))
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    set_instruction_registry(iroha_data_model::instruction_registry::default());
    let mut out = io::stdout().lock();
    for alg in [Algorithm::Ed25519, Algorithm::Secp256k1, Algorithm::Sm2] {
        for seed in 1..=12u8 {
            // Include both identity-length boundaries and a multibyte UTF-8 controller.
            let pair = if alg == Algorithm::Sm2 && seed <= 3 {
                let id = match seed {
                    1 => String::new(),
                    2 => "署名者-é".into(),
                    _ => "z".repeat(8191),
                };
                let key = iroha_crypto::sm::encode_sm2_private_key_payload(&id, &[seed; 32])?;
                KeyPair::from_private_key(iroha_crypto::PrivateKey::from_bytes(alg, &key)?)?
            } else {
                KeyPair::from_seed(vec![seed; 32], alg)
            };
            let pin = network(0x41);
            let mut builder = TransactionBuilder::new(
                pin,
                AccountId::new(pair.public_key().clone()),
                FeePaymentIntent::authority(Vec::new(), None),
            );
            builder.set_creation_time(std::time::Duration::from_millis(1_000 + u64::from(seed)));
            let tx = builder
                .with_instructions([Log::new(Level::INFO, format!("observer {seed}"))])
                .sign(pair.private_key());
            tx.verify_signature()?;
            let wire = norito::to_bytes(&tx)?;
            emit(&mut out, &wire, &pin)?;
            emit(&mut out, &wire, &network(0x43))?;
            emit(&mut out, &wire[..wire.len() - 1], &pin)?;
            let mut wrong_schema = wire.clone();
            wrong_schema[6] ^= 1;
            emit(&mut out, &wrong_schema, &pin)?;
            let flags = wire[39];
            let body = &wire[40..];
            for index in [14, 32, 80, 121, body.len() - 4] {
                let mut damaged = body.to_vec();
                damaged[index] ^= 1;
                let reframed = norito::core::frame_bare_with_header_flags::<SignedTransaction>(
                    &damaged, flags,
                )?;
                emit(&mut out, &reframed, &pin)?;
            }
        }
    }
    Ok(())
}
