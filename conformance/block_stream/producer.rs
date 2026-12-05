//! Emit the stock Torii stream message for an original canonical Kura block.
use iroha_allocation::AllocationBudget;
use iroha_data_model::block::{
    SharedSignedBlock, SignedBlock,
    stream::{BlockMessage, BlockMessageSend},
};
use std::{env, fs};

fn main() {
    let args: Vec<_> = env::args_os().skip(1).collect();
    assert_eq!(args.len(), 2);
    let original = fs::read(&args[0]).unwrap();
    assert_eq!(original.first(), Some(&1));
    let block: SignedBlock = norito::decode_canonical(&original[1..]).unwrap();
    assert_eq!(block.encode_wire().unwrap(), original);
    let budget = AllocationBudget::new(SharedSignedBlock::allocation_layout().size());
    let owner = SharedSignedBlock::try_new(block, &budget).unwrap();
    let message = norito::to_bytes(&BlockMessageSend(owner)).unwrap();
    let received: BlockMessage = norito::decode_canonical(&message).unwrap();
    assert_eq!(received.0.encode_wire().unwrap(), original);
    fs::write(&args[1], message).unwrap();
}
