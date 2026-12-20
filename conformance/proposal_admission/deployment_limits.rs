//! Check the signed deployment against both sides of the instruction limit.
use iroha_core::{sumeragi::payload, tx::AcceptedTransaction};
use iroha_crypto::Algorithm;
use iroha_data_model::{
    crypto_admission_policy::CryptoAdmissionPolicyV1,
    parameter::{Parameters, system::TransactionParameter},
    prelude::Parameter,
    transaction::TransactionEntrypoint,
};
use iroha_primitives::time::TimeSource;
use std::{error::Error, fs, num::NonZeroU64, path::PathBuf, time::Duration};

fn main() -> Result<(), Box<dyn Error>> {
    let path = PathBuf::from(
        std::env::args_os()
            .nth(1)
            .ok_or("expected an H2 directory")?,
    );
    iroha_data_model::isi::set_instruction_registry(
        iroha_data_model::instruction_registry::default(),
    );
    let block = payload::decode(&fs::read(path.join("block.nrt"))?)?;
    let [TransactionEntrypoint::External(tx)] = block.external_entrypoints_slice() else {
        return Err("expected one external signed transaction".into());
    };
    let network = tx.network_id().ok_or("missing network")?;
    let policy = CryptoAdmissionPolicyV1::new(vec![Algorithm::Ed25519])?;
    let (_clock, source) = TimeSource::new_mock(block.header().creation_time());
    for limit in [2, 3] {
        let mut params = Parameters::default();
        params.set_parameter(Parameter::Transaction(
            TransactionParameter::MaxInstructions(NonZeroU64::new(limit).unwrap()),
        ));
        let result = AcceptedTransaction::accept_with_time_source(
            tx.clone(),
            network,
            Duration::ZERO,
            params.transaction(),
            &policy,
            &source,
        );
        println!("{limit} {:?}", result.as_ref().err());
        assert_eq!(result.is_ok(), limit == 3);
        fs::write(
            path.join(format!("deployment-limit-{limit}.bare")),
            norito::codec::encode_adaptive(&params),
        )?;
    }
    Ok(())
}
