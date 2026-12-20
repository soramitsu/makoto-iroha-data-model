//! Mutate the seven certified Nexus fee receipts, preserving canonical wire.
//! The Rust receipt validator checks the input and arithmetic. Actual rates,
//! counters, route and outcome are independently bound to the certified run.
use iroha_crypto::{Algorithm, KeyPair};
use iroha_data_model::block::decode_framed_signed_block;
use iroha_data_model::{block::consensus::NexusFeeReceipt, nexus::FeeDebitSource, prelude::*};
use norito::{
    codec::{decode_bare_with_layout, encode_bare_with_layout},
    core::WireLayout::Compact,
};
use std::{
    error::Error,
    io::{self, Read, Write},
};

fn field(input: &mut &[u8]) -> io::Result<Vec<u8>> {
    let mut len = [0; 4];
    input.read_exact(&mut len)?;
    let n = u32::from_le_bytes(len) as usize;
    if n > input.len() {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    let (field, tail) = input.split_at(n);
    *input = tail;
    Ok(field.to_vec())
}

fn main() -> Result<(), Box<dyn Error>> {
    iroha_data_model::isi::set_instruction_registry(
        iroha_data_model::instruction_registry::default(),
    );
    let mut bytes = Vec::new();
    io::stdin().read_to_end(&mut bytes)?;
    let mut input = bytes.as_slice();
    let mut out = io::stdout().lock();
    let other = KeyPair::from_seed(vec![43; 32], Algorithm::Ed25519);
    while !input.is_empty() {
        let block = decode_framed_signed_block(&field(&mut input)?)?;
        let height = block.header().height().get();
        let [entry] = block.external_entrypoints_slice() else {
            return Err("expected one signed external transaction".into());
        };
        let original = field(&mut input)?;
        let receipt: NexusFeeReceipt = decode_bare_with_layout(&original, Compact)?;
        assert_eq!(encode_bare_with_layout(&receipt, Compact)?, original);
        receipt.validate_for_network_input(entry, height)?;
        let amount = receipt.fee_amount.to_string().parse::<u64>()?;
        for mode in 0..=13 {
            let mut changed = receipt.clone();
            match mode {
                0 => (),
                1 => changed.version += 1,
                2 => changed.source_id[0] ^= 1,
                3 => changed.block_height += 1,
                4 => {
                    changed.debit_source =
                        FeeDebitSource::Account(AccountId::new(other.public_key().clone()))
                }
                5 => changed.schedule.tx_bytes_len -= 50,
                6 => changed.fee_amount = Quantity::from(amount + 1),
                7 => changed.schedule.instruction_count += 1,
                8 => changed.schedule.gas_used += 1,
                9 => changed.schedule.base_fee = Quantity::from(3_u32),
                10 => {
                    // Correct arithmetic but above the 100,000 signed limit.
                    changed.fee_amount = Quantity::from(amount + 100_000);
                    changed.schedule.base_fee = Quantity::from(100_002_u32);
                }
                11 => {
                    changed.schedule.instruction_count += 1;
                    changed.fee_amount = Quantity::from(amount + 1);
                }
                12 => {
                    changed.schedule.gas_used += 1;
                    changed.fee_amount = Quantity::from(amount + 1);
                }
                13 => {
                    changed.schedule.base_fee = Quantity::from(3_u32);
                    changed.fee_amount = Quantity::from(amount + 1);
                }
                _ => unreachable!(),
            }
            let valid = changed.validate_for_network_input(entry, height).is_ok();
            assert_eq!(
                valid,
                matches!(mode, 0 | 11..=13),
                "height {height} case {mode}"
            );
            let wire = encode_bare_with_layout(&changed, Compact)?;
            out.write_all(&[u8::from(valid)])?;
            out.write_all(&u32::try_from(wire.len())?.to_le_bytes())?;
            out.write_all(&wire)?;
        }
    }
    Ok(())
}
