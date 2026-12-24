// SPDX-License-Identifier: GPL-3.0-or-later

use std::io::{self, Write};
use std::process::ExitCode;

use ndstool::cli::{self, Action, Command, Options};
use ndstool::keys::Keys;
use ndstool::{Error, Result, create, extract, hook, info, secure};

fn run(options: &Options, out: &mut dyn Write) -> Result<()> {
    cli::title(out)?;
    cli::check(options)?;
    for &action in &options.actions {
        let program = options
            .program
            .as_deref()
            .ok_or_else(|| Error::new("No NDS filename given."))?;
        match action {
            Action::Info => info::show(program, options, &Keys::from_env()?, out)?,
            Action::FixChecksums => info::fix_checksums(program)?,
            Action::SecureArea(option) => secure::run(program, option, &Keys::from_env()?, out)?,
            Action::List => extract::list(program, options, out)?,
            Action::Extract => extract::run(program, options, out)?,
            Action::Create => create::run(program, options, &Keys::from_env()?, out)?,
            Action::Hook => {
                let arm7 = options
                    .arm7
                    .as_deref()
                    .ok_or_else(|| Error::new("-k needs the ARM7 code, given with -7."))?;
                hook::run(program, arm7)?;
            }
        }
    }
    Ok(())
}

fn main() -> ExitCode {
    let mut out = io::stdout().lock();
    let result = cli::parse(std::env::args_os().skip(1)).and_then(|command| match command {
        Command::Run(options) => run(&options, &mut out).map(|()| ExitCode::SUCCESS),
        Command::Help { option, success } => {
            cli::help(option.as_deref(), &mut out)?;
            Ok(if success {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            })
        }
    });
    result.unwrap_or_else(|error| {
        // What was printed so far comes first.
        let _ = out.flush();
        eprintln!("{error}");
        ExitCode::FAILURE
    })
}
