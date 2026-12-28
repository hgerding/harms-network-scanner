//! Opens the window on Linux from the program without one.
//!
//! Linux refuses to start a program when one of its libraries is missing, before it can say anything.
//! So the Linux package has two programs: this one needs no libraries for the window, runs the typed
//! commands, and starts the other one, or says what that one is missing.

use std::ffi::OsStr;
use std::io::IsTerminal;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};

/// The program with the window, when it lies beside this one.
pub fn program() -> Option<PathBuf> {
    let window = std::env::current_exe().ok()?.with_file_name("harms-network-scanner-window");
    window.is_file().then_some(window)
}

/// Becomes the program with the window. Comes back only when that cannot start.
pub fn open(window: &Path) -> ExitCode {
    let reason = match Command::new(window).arg("--version").stdin(Stdio::null()).output() {
        Ok(tried) if tried.status.success() => {
            Command::new(window).args(std::env::args_os().skip(1)).exec().to_string()
        }
        Ok(tried) => String::from_utf8_lossy(&tried.stderr).trim().to_string(),
        Err(error) => error.to_string(),
    };
    let system = std::fs::read_to_string("/etc/os-release").unwrap_or_default();
    show(&explain(&reason, &system));
    ExitCode::FAILURE
}

/// `reason` is what Linux said, and `system` its description of itself.
fn explain(reason: &str, system: &str) -> String {
    let missing = reason
        .split_once("error while loading shared libraries: ")
        .and_then(|(_, rest)| rest.split_once(": cannot open shared object file"))
        .map(|(library, _)| library);
    let Some(library) = missing else {
        return format!("The window cannot open: {reason}\n\nThe typed commands still work. --help lists them.");
    };
    let install = match install(system) {
        Some(command) => format!("Install it with this command, then start the program again:\n\n  {command}"),
        None => "Install WebKitGTK 4.1 and libxdo (part of xdotool) with the package manager of your Linux, \
                 then start the program again."
            .into(),
    };
    format!(
        "The window needs WebKit and libraries that belong to it, and this one is missing here: {library}\n\n\
         {install}\n\nThe typed commands work without it. --help lists them."
    )
}

fn install(system: &str) -> Option<&'static str> {
    let names: Vec<&str> = system
        .lines()
        .filter_map(|line| line.strip_prefix("ID=").or_else(|| line.strip_prefix("ID_LIKE=")))
        .flat_map(|names| names.trim_matches(['"', '\'']).split(' '))
        .collect();
    [
        (["debian", "ubuntu"], "sudo apt install libwebkit2gtk-4.1-0 libxdo3"),
        (["fedora", "rhel"], "sudo dnf install webkit2gtk4.1 libxdo"),
        (["arch", "archlinux"], "sudo pacman -S webkit2gtk-4.1 xdotool"),
    ]
    .into_iter()
    .find(|(systems, _)| systems.iter().any(|s| names.contains(s)))
    .map(|(_, command)| command)
}

/// In the terminal, and after a double-click in whatever can show a message on this desktop.
fn show(text: &str) {
    eprintln!("{text}");
    if std::io::stderr().is_terminal() {
        return;
    }
    let title = harms_network_scanner_core::DISPLAY_NAME;
    let ways: [(&str, &[&str]); 4] = [
        ("zenity", &["--error", "--no-markup", "--title", title, "--text", text]),
        ("kdialog", &["--title", title, "--error", text]),
        ("xmessage", &["-center", text]),
        ("notify-send", &[title, text]),
    ];
    for (program, arguments) in ways {
        let done = Command::new(program).args(arguments.iter().map(OsStr::new)).stderr(Stdio::null()).status();
        // xmessage ends with 0 and zenity with 0 or 1, depending on how the message was closed.
        if done.is_ok_and(|status| matches!(status.code(), Some(0 | 1))) {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_missing_library_is_explained_with_the_command_for_this_linux() {
        let said = "./x: error while loading shared libraries: libwebkit2gtk-4.1.so.0: cannot open shared object file: No such file or directory";
        for (system, wanted) in [
            ("NAME=x\nID=debian\n", "apt install"),
            ("ID=linuxmint\nID_LIKE=\"ubuntu debian\"", "apt install"),
            ("ID=\"rocky\"\nID_LIKE=\"rhel centos fedora\"", "dnf install"),
            ("ID=arch", "pacman -S"),
            ("ID=nixos", "package manager of your Linux"),
        ] {
            let text = explain(said, system);
            assert!(text.contains(": libwebkit2gtk-4.1.so.0\n") && text.contains(wanted), "{text}");
        }
        assert!(explain("Permission denied", "ID=debian").starts_with("The window cannot open: Permission denied"));
    }
}
