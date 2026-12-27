//! The command line and the window around the scanning library.

mod args;
mod cli;
#[cfg(windows)]
mod gui;
mod outside;

use std::process::ExitCode;

const GUIDE: &str = include_str!("../docs/GUIDE.md");

fn main() -> ExitCode {
    let args = match read_args() {
        Ok(args) => args,
        Err(reason) => return cli::usage(&reason),
    };
    // A double-click passes no arguments. `--cli` says a terminal is meant, instead of guessing from
    // whether one is attached.
    let window_wanted = args.command == "gui" || (args.command.is_empty() && !args.has("cli"));
    if window_wanted && cfg!(windows) && !args.has("help") && !args.has("version") {
        return open_window(&args);
    }
    cli::run(&args)
}

fn read_args() -> Result<args::Args, String> {
    let words: Result<Vec<String>, _> = std::env::args_os().skip(1).map(|word| word.into_string()).collect();
    args::parse(words.map_err(|word| format!("{word:?} is not valid text"))?)
}

#[cfg(windows)]
fn open_window(args: &args::Args) -> ExitCode {
    match gui::run(args.get("data-dir")) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(not(windows))]
fn open_window(_: &args::Args) -> ExitCode {
    unreachable!("only called on Windows")
}
