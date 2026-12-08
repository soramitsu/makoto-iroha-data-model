//! Decode the complete bare compact TransactionPayload using Iroha's production decoder.
use std::io::{self, Read};
use std::process::ExitCode;

use iroha_data_model::{isi::set_instruction_registry, transaction::TransactionPayload};
use norito::{codec::decode_bare_with_layout, core::WireLayout};

fn main() -> io::Result<ExitCode> {
    set_instruction_registry(iroha_data_model::instruction_registry::default());
    let mut payload = Vec::new();
    io::stdin().lock().read_to_end(&mut payload)?;
    let decoded = decode_bare_with_layout::<TransactionPayload>(&payload, WireLayout::Compact);
    Ok(ExitCode::from(u8::from(decoded.is_err())))
}
