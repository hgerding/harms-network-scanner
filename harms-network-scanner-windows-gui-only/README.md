<img src="logo/logo.svg" width="128" alt="A train track running into the distance, with yellow and black striped rails">

# Harms Network Scanner Windows GUI Only

Finds the devices on a network and their open ports, remembers every scan, and shows what changed.
It has a window for Windows and a full command line.

Scan only networks you own or have written permission to test.

## Run it

```
cargo run --release                          # opens the window (Windows)
cargo run --release -- scan 192.168.1.0/24   # scans from the terminal
```

Everything else is in the guide: press F1 in the window, or read [GUIDE.md](GUIDE.md).

## Compile it on Windows

1. Install Rust from <https://rustup.rs>: download `rustup-init.exe` and run it. If it says that the
   Visual Studio C++ Build Tools are missing, let it install them. Rust needs their linker.
2. Close the terminal and open a new PowerShell, so that it finds `cargo`.
3. Go to this folder and compile:

   ```
   cd C:\Projects\harms-network-scanner-windows-gui-only
   cargo build --release
   ```

The finished program is `target\release\harms-network-scanner-windows-gui-only.exe`. Double-click it, or copy
it anywhere; it needs no other files.

## Compile it on Linux

For Debian and Ubuntu; other systems have the same packages under similar names.

1. Install a C compiler and the libraries, then Rust:

   ```
   sudo apt install curl build-essential libsqlite3-dev
   curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
   . "$HOME/.cargo/env"
   ```

2. Go to this folder and compile:

   ```
   cargo build --release
   ```

The finished program is `target/release/harms-network-scanner-windows-gui-only`. Linux has the command line only;
the window is made with the controls of Windows. Everything else works the same: scans, history,
comparisons, profiles, schedules and exports. A computer that only runs the program needs the package
`libsqlite3-0`, which most already have.

## If it does not compile

- `error: linker link.exe not found` (Windows): the C++ Build Tools are missing. Run the Visual Studio
  Installer and add "Desktop development with C++".
- `failed to remove file ... Access is denied` (Windows): the program is still running. Close it first.
- An older Rust complains about the edition or a version: `rustup update`.
- `unable to find library -lsqlite3` (Linux): `sudo apt install libsqlite3-dev`.

## The crates, for an audit

| Crate | What it is for | Published by | License | Runs while compiling |
| --- | --- | --- | --- | --- |
| windows-sys 0.61.2 | The names of the functions in Windows, so that Rust can call them. Holds no logic | [Microsoft](https://github.com/microsoft/windows-rs) | MIT or Apache-2.0 | no |
| windows-link 0.2.1 | Comes with windows-sys and tells the compiler which Windows file holds a function | [Microsoft](https://github.com/microsoft/windows-rs) | MIT or Apache-2.0 | no |
| libc 0.2.192 | The same for Linux, instead of the two above | [rust-lang](https://github.com/rust-lang/libc) | MIT or Apache-2.0 | yes, asks which system it is on |

That is all: two on Windows, one on Linux. `cargo tree` shows the current state and `cargo audit`
(after `cargo install cargo-audit`) looks for known problems. GitHub checks both on every change and
fails above ten crates.

Fewer crates mean fewer strangers to trust, and also that nobody else checks this code. So the code in
this folder is the larger part of an audit. Look at these files first:

| File | Why |
| --- | --- |
| `src/raw.rs` | Builds packets and reads the answers, which anyone on the network can send |
| `src/probe.rs` | Reads what open ports say, also from strangers |
| `src/sys/windows.rs`, `src/sys/linux.rs` | Call the system directly: sockets, ping, ARP, Npcap |
| `src/db.rs` | Calls the SQLite in Windows (`winsqlite3.dll`) or Linux directly |
| `src/gui/win.rs`, `src/gui/look.rs`, `src/gui/mod.rs` | Call Windows directly for the window and its looks |
| `src/json.rs`, `src/args.rs` | Read the settings file, imported lists and the command line |
| `src/makers.rs` | Starts `curl` from the system to fetch the list of adapter makers from IEEE, only when asked |
| `build.rs` | Runs while compiling. Only adds `app.manifest` and the logo to the program |

Direct calls to the system are the lines marked `unsafe`. They are only in `src/sys/`, `src/db.rs`,
`src/gui/win.rs` and `src/gui/mod.rs`; the rest is checked by the compiler.

## Data that comes with it

`data/makers.txt` says who made a network adapter. It is IEEE's public registry (MA-L, MA-M, MA-S) of
2026-12-25, taken from the npm package [oui-data](https://github.com/silverwind/oui-data) 2.1.89,
Copyright (c) silverwind, BSD 2-Clause; the full text is in [data/LICENSE](data/LICENSE).

## Responsible use

This is a tool for looking after networks that you own or have permission to scan. Like most network
tools it can also be misused, and what makes it useful cannot be separated from that. Scanning without
permission may be against the law or your provider's rules. You are responsible for how you use it.

It is provided as is, without warranty of any kind.

## Free, all of it

This program is free, and every feature is included for everyone. Nothing is locked behind a payment, and
nothing ever will be. If it saves you time and you would like to say thanks, donations are welcome, but
you never have to. A link for them will follow here.

## License

Copyright (C) 2026 hgerding

This program is free software: you can redistribute it and/or modify it under the terms of the GNU
Affero General Public License as published by the Free Software Foundation, either version 3 of the
License, or (at your option) any later version. The full text is in [LICENSE](LICENSE).

In short: anyone may use, change and share it. Whoever passes it on, or lets others use a changed
version over a network, must give them the source code under the same license.

The three crates and the list of adapter makers keep their own licenses, which are named above.
