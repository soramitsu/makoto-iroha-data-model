//! Encode baseline and governed C10 rejection reasons with the Rust data model.
use iroha_data_model::{
    ValidationFail,
    isi::error::{InstructionExecutionError as Instruction, MathError},
    ivm_c10::{TransactionRejectionReasonC10V1 as C10, ValidationFailC10V1 as ValidationC10},
    transaction::error::TransactionRejectionReason as Baseline,
};
use norito::core::WireLayout;

fn emit(expected: u8, wire: Vec<u8>) {
    print!("{expected} ");
    for value in wire {
        print!("{value:02x}");
    }
    println!();
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let issuer = include_bytes!("issuer.bin");
    let overdraft = include_bytes!("overdraft.bin");
    let custody = include_bytes!("fee-custody.bin");
    let zero_mint = include_bytes!("zero-mint.bin");
    let Baseline::Validation(ValidationFail::InstructionFailed(Instruction::InvariantViolation(
        message,
    ))) = norito::codec::decode_bare_with_layout(issuer, WireLayout::Compact)?
    else {
        return Err("unexpected captured issuer rejection".into());
    };
    let cases = [
        (0, Instruction::Math(MathError::NotEnoughQuantity)),
        (2, Instruction::InvariantViolation(message.clone())),
        (
            130,
            Instruction::InvariantViolation("insufficient fee custody balance".into()),
        ),
        // The executor's MINT_ZERO: the receipt compares with its verdict directly.
        (
            145,
            Instruction::InvariantViolation("asset mint amount must be non-zero".into()),
        ),
        (
            255,
            Instruction::InvariantViolation("asset mint amount must be nonzero".into()),
        ),
        (255, Instruction::Math(MathError::Overflow)),
        (255, Instruction::Math(MathError::DivideByZero)),
        (255, Instruction::Conversion(message.to_string())),
        (
            255,
            Instruction::InvariantViolation(format!("{message} ").into()),
        ),
        (
            255,
            Instruction::InvariantViolation(message.replace("7jaU", "7jbU").into()),
        ),
        (
            255,
            Instruction::InvariantViolation(message.replace("explicit subject", "subject").into()),
        ),
    ];
    for (expected, instruction) in cases {
        let baseline = Baseline::Validation(ValidationFail::InstructionFailed(instruction.clone()));
        let selected = C10::Validation(ValidationC10::InstructionFailed(instruction));
        let ordinary = norito::codec::encode_bare_with_layout(&baseline, WireLayout::Compact)?;
        let c10 = norito::codec::encode_bare_with_layout(&selected, WireLayout::Compact)?;
        if expected == 0 {
            assert_eq!(ordinary.as_slice(), overdraft);
            assert_eq!(c10.as_slice(), overdraft);
        }
        if expected == 2 {
            assert_eq!(ordinary.as_slice(), issuer);
            assert_eq!(c10.as_slice(), issuer);
        }
        if expected == 130 {
            assert_eq!(ordinary.as_slice(), custody);
            assert_eq!(c10.as_slice(), custody);
        }
        if expected == 145 {
            assert_eq!(ordinary.as_slice(), zero_mint);
            assert_eq!(c10.as_slice(), zero_mint);
        }
        emit(expected, ordinary);
        emit(expected, c10);
    }
    emit(
        255,
        norito::codec::encode_bare_with_layout(
            &Baseline::Validation(ValidationFail::NotPermitted(message.to_string())),
            WireLayout::Compact,
        )?,
    );
    emit(
        255,
        norito::codec::encode_bare_with_layout(
            &C10::Validation(ValidationC10::NotPermitted(message.to_string())),
            WireLayout::Compact,
        )?,
    );
    Ok(())
}
