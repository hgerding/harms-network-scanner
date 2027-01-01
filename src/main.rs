//! Command line and desktop window around `harms-network-scanner-core`.

mod cli;
#[cfg(feature = "gui")]
mod gui;
#[cfg(feature = "gui")]
mod outside;
#[cfg(all(target_os = "linux", not(feature = "gui")))]
mod window;
mod words;

use std::process::ExitCode;

use clap::Parser;

fn main() -> ExitCode {
    let args = cli::Args::parse();
    let window_wanted = match args.command {
        Some(cli::Command::Gui) => true,
        // A double-click passes no arguments. `--cli` says a terminal is meant, instead of guessing
        // from whether one is attached.
        None => has_window() && !args.cli,
        Some(_) => false,
    };
    if window_wanted {
        return open_window(args);
    }
    match cli::run(args) {
        Ok(code) => code,
        Err(error) => {
            eprintln!("error: {error:#}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(feature = "gui")]
fn open_window(args: cli::Args) -> ExitCode {
    #[cfg(windows)]
    // SAFETY: plain console calls; the buffer length matches the one passed.
    unsafe {
        use windows_sys::Win32::System::Console::{
            FreeConsole, GetConsoleProcessList, STD_ERROR_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, SetStdHandle,
        };
        let mut owners = [0u32; 2];
        // Alone in the console means Windows made it for a double-click, so close that empty box.
        if GetConsoleProcessList(owners.as_mut_ptr(), 2) == 1 {
            FreeConsole();
            // Windows keeps the numbers of its handles and gives them to something else. Starting another program, such
            // as the email program, then fails now and then with error 50.
            for handle in [STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, STD_ERROR_HANDLE] {
                SetStdHandle(handle, std::ptr::null_mut());
            }
        }
    }
    match gui::launch(args.data_dir.as_deref()) {
        Ok(()) => ExitCode::SUCCESS,
        // It has been told already.
        Err(_) => ExitCode::FAILURE,
    }
}

#[cfg(not(feature = "gui"))]
fn open_window(_: cli::Args) -> ExitCode {
    #[cfg(target_os = "linux")]
    if let Some(program) = window::program() {
        return window::open(&program);
    }
    eprintln!("error: this build has no window; build with the gui feature, or see --help");
    ExitCode::from(2)
}

fn has_window() -> bool {
    #[cfg(all(target_os = "linux", not(feature = "gui")))]
    return window::program().is_some();
    #[cfg(not(all(target_os = "linux", not(feature = "gui"))))]
    cfg!(feature = "gui")
}
