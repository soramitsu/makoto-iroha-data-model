//! Project canonical transaction entry sequences and their original Rust Merkle commitments.
use iroha_crypto::MerkleTree;
use iroha_data_model::transaction::{SignedTransaction, TransactionDomain, TransactionEntrypoint};
use std::io::{self, Read, Write};

fn emit(
    out: &mut impl Write,
    pin: &[u8; 32],
    root: &[u8],
    sequence: &[u8],
    expected: bool,
) -> io::Result<()> {
    let len = u32::try_from(sequence.len()).unwrap().to_le_bytes();
    out.write_all(&len[..3])?;
    out.write_all(pin)?;
    out.write_all(root)?;
    out.write_all(sequence)?;
    eprintln!("{}", u8::from(expected));
    Ok(())
}
fn cases(
    out: &mut impl Write,
    entries: &[TransactionEntrypoint],
    pin: &[u8; 32],
) -> Result<(), Box<dyn std::error::Error>> {
    let root = MerkleTree::root_from_typed_leaves(entries.iter().map(TransactionEntrypoint::hash))
        .unwrap();
    let seq = norito::codec::encode_bare_with_layout(
        &entries.to_vec(),
        norito::core::WireLayout::Compact,
    )?;
    emit(out, pin, root.as_ref(), &seq, true)?;
    let mut foreign = *pin;
    foreign[0] ^= 1;
    emit(out, &foreign, root.as_ref(), &seq, false)?;
    let mut wrong = [0; 32];
    wrong.copy_from_slice(root.as_ref());
    wrong[0] ^= 1;
    emit(out, pin, &wrong, &seq, false)?;
    emit(out, pin, root.as_ref(), &seq[..seq.len() - 1], false)?;
    let mut extra = seq;
    extra.push(0);
    emit(out, pin, root.as_ref(), &extra, false)?;
    Ok(())
}
fn main() -> Result<(), Box<dyn std::error::Error>> {
    iroha_data_model::isi::set_instruction_registry(
        iroha_data_model::instruction_registry::default(),
    );
    let mut out = io::BufWriter::new(io::stdout().lock());
    let mut input = io::stdin().lock();
    let mut tag = [0; 2];
    let mut originals = Vec::new();
    let mut pin = [0; 32];
    while input.read(&mut tag[..1])? != 0 {
        input.read_exact(&mut tag[1..])?;
        let mut candidate = [0; 32];
        input.read_exact(&mut candidate)?;
        let mut wire = vec![0; u16::from_le_bytes(tag) as usize];
        input.read_exact(&mut wire)?;
        if let Ok(tx) = norito::decode_from_bytes::<SignedTransaction>(&wire)
            && matches!(tx.payload().domain(), TransactionDomain::Network(id) if id.as_bytes()==&candidate)
            && tx.verify_signature().is_ok()
        {
            if !originals.is_empty() {
                assert_eq!(pin, candidate);
            }
            pin = candidate;
            originals.push(TransactionEntrypoint::External(tx));
        }
    }
    assert_eq!(originals.len(), 36);
    for entry in &originals {
        cases(&mut out, std::slice::from_ref(entry), &pin)?;
    }
    for seed in [0, 1, 2, 10] {
        cases(
            &mut out,
            &[
                originals[seed].clone(),
                originals[12 + seed].clone(),
                originals[24 + seed].clone(),
            ],
            &pin,
        )?;
    }
    Ok(())
}
