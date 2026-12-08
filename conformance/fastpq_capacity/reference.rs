//! Native canonical terminal measurements and exact FASTPQ/terminal input ceilings.
use iroha_data_model::{
    block::output_budget::ExecutionOutputTerminalCeilings,
    parameter::{ExecutionOutputPolicyV1 as Output, FastpqSourcePolicyV1 as Source},
};
use std::{env, fs, path::Path};

fn sample(base: &Path, index: &mut usize, output: Output, source: Source) {
    let directory = base.join(index.to_string());
    fs::create_dir_all(&directory).unwrap();
    fs::write(
        directory.join("output"),
        norito::codec::encode_bare_with_layout(&output, norito::core::WireLayout::Compact).unwrap(),
    )
    .unwrap();
    fs::write(
        directory.join("source"),
        norito::codec::encode_bare_with_layout(&source, norito::core::WireLayout::Compact).unwrap(),
    )
    .unwrap();
    fs::write(
        directory.join("maximum"),
        source
            .maximum_network_inputs(output)
            .map_or(-1, i64::from)
            .to_string(),
    )
    .unwrap();
    *index += 1;
}

fn main() {
    let folder = env::args_os().nth(1).unwrap();
    let out = Path::new(&folder);
    let source = Source::bootstrap();
    let output = Output::bootstrap();
    let terminals = ExecutionOutputTerminalCeilings::derive()
        .unwrap()
        .envelope(1, 1)
        .terminal_bytes;
    println!("{} {} {}", terminals[0], terminals[1], terminals[2]);
    let mut index = 0;
    sample(out, &mut index, output, source);
    for bound in 0..=30 {
        let mut changed = source;
        changed.block.max_executed_entries = 64 + 64 + 256 + 512 + 257 * bound;
        sample(out, &mut index, output, changed);
    }
    for pipe in [0, 1, 16, 100, 256, 1024, u32::MAX] {
        for time in [0, 1, 512, u32::MAX] {
            let mut changed = output;
            changed.max_pipeline_triggers = pipe;
            changed.max_time_invocations = time;
            sample(out, &mut index, changed, source);
        }
    }
    for count in [0, 1, 512, 768, 1025, 65536, u32::MAX] {
        let mut changed = output;
        changed.max_outputs = count;
        sample(out, &mut index, changed, source);
        let mut limited = source;
        limited.max_native_maintenance_invocations = count;
        sample(out, &mut index, output, limited);
        limited = source;
        limited.mandatory.max_retained_obligations = count;
        sample(out, &mut index, output, limited);
    }
    for bytes in [0, 1, 128, 1024, 256 * 1024, 67108864, u64::MAX] {
        let mut changed = output;
        changed.max_total_output_bytes = bytes;
        sample(out, &mut index, changed, source);
        changed = output;
        changed.max_output_bytes = bytes;
        sample(out, &mut index, changed, source);
        let mut limited = source;
        limited.block.max_input_transcript_bytes = bytes;
        sample(out, &mut index, output, limited);
        limited = source;
        limited.intrinsic.max_input_transcript_bytes = bytes;
        sample(out, &mut index, output, limited);
        limited = source;
        limited.block.max_total_statement_bytes = bytes;
        sample(out, &mut index, output, limited);
        limited = source;
        limited.intrinsic.max_statement_bytes = bytes;
        sample(out, &mut index, output, limited);
    }
}
