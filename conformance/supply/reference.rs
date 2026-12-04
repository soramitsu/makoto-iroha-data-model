//! Generate strict ordinary asset instruction cases using Rust Norito and the native gas meter.
use iroha_core::gas::{DEFAULT_ZK_GAS, meter_instruction};
use iroha_data_model::{
    asset::AssetBalanceScope,
    isi::mint_burn::{BurnBox, MintBox},
    prelude::*,
};
use norito::core::WireLayout;
use std::{env, error::Error, fs};

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|n| format!("{n:02x}")).collect()
}

fn emit(
    mode: u8,
    wire: &[u8],
    net: &str,
    instruction: &InstructionBox,
) -> Result<(), Box<dyn Error>> {
    let any = instruction.as_any();
    let details = if let Some(MintBox::Asset(v)) = any.downcast_ref::<MintBox>() {
        Some((1, v.destination(), v.object(), v.destination().account()))
    } else if let Some(BurnBox::Asset(v)) = any.downcast_ref::<BurnBox>() {
        Some((2, v.destination(), v.object(), v.destination().account()))
    } else if let Some(TransferBox::Asset(v)) = any.downcast_ref::<TransferBox>() {
        Some((3, v.source(), v.object(), v.destination()))
    } else {
        None
    };
    if let Some((tag, asset, quantity, to)) = details
        && *asset.scope() == AssetBalanceScope::Global
    {
        let holder = asset.account().try_signatory().ok_or("holder")?;
        let recipient = to.try_signatory().ok_or("recipient")?;
        println!(
            "{mode} {} {net} {tag} {} {} {} {} {}",
            hex(wire),
            hex(holder.to_bytes().1),
            hex(&asset.definition().aid_bytes()),
            hex(recipient.to_bytes().1),
            quantity,
            meter_instruction(instruction, &DEFAULT_ZK_GAS)?
        );
    } else {
        println!("{mode} {} {net} 255", hex(wire));
    }
    Ok(())
}

fn main() -> Result<(), Box<dyn Error>> {
    iroha_data_model::isi::set_instruction_registry(
        iroha_data_model::instruction_registry::default(),
    );
    let empty = "00".repeat(32);
    let mut seed = None;
    for path in env::args().skip(1) {
        let wire = fs::read(path)?;
        let transaction: SignedTransaction = norito::decode_from_bytes(&wire)?;
        transaction.verify_signature()?;
        let Executable::Instructions(sequence) = transaction.instructions() else {
            return Err("instruction list".into());
        };
        if sequence.len() != 1 {
            return Err("one signed instruction expected".into());
        }
        let item = &sequence[0];
        let domain = transaction.network_id().ok_or("network")?;
        emit(2, &wire, &hex(domain.as_bytes()), item)?;
        let bare = norito::codec::encode_bare_with_layout(item, WireLayout::Compact)?;
        emit(1, &bare, &empty, item)?;
        if let Some(MintBox::Asset(v)) = item.as_any().downcast_ref::<MintBox>() {
            seed = Some(v.destination().clone());
        }
    }
    let global = seed.ok_or("supply fixture")?;
    let local = AssetId::with_scope(
        global.definition().clone(),
        global.account().clone(),
        AssetBalanceScope::Dataspace(7u64.into()),
    );
    for asset in [global.clone(), local] {
        for q in [
            "0",
            "0.0000000000000000000000000001",
            "42",
            "10000000000000000000000000000000000000001",
        ] {
            let quantity = q.parse::<Quantity>()?;
            for item in [
                InstructionBox::from(Mint::asset_quantity(quantity.clone(), asset.clone())),
                InstructionBox::from(Burn::asset_quantity(quantity.clone(), asset.clone())),
            ] {
                let bare = norito::codec::encode_bare_with_layout(&item, WireLayout::Compact)?;
                emit(1, &bare, &empty, &item)?;
            }
        }
    }
    Ok(())
}
