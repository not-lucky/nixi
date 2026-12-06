#![deny(unsafe_code)]

use std::process::ExitCode;

use nixi_core::exit_code::to_exit_code;

fn main() -> ExitCode {
    to_exit_code(nixi_cli::run_from_process_env())
}
