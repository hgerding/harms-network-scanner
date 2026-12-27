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

## Two crates

On Windows it uses `windows-sys` and the `windows-link` that comes with it. Both are Microsoft's list
of the functions in Windows and contain no logic. On Linux, where only the command line works, it
uses `libc` instead.

What other projects take from crates is written here or comes with the system:

| Part | Where |
| --- | --- |
| Database | the SQLite in Windows (`winsqlite3.dll`) or Linux, called from `src/db.rs` |
| Window | Windows' own controls, `src/gui/` |
| JSON, command line options | `src/json.rs`, `src/args.rs` |
| Sockets, ping, ARP, raw packets | `src/sys/`, `src/raw.rs` |
| Downloading the list of adapter makers | the `curl` in Windows or Linux, `src/makers.rs` |

Fewer crates mean fewer strangers to trust, and also that nobody else checks this code. The parts
that read data from the network deserve the closest look: `src/raw.rs`, `src/sys/`, and the greetings
read in `src/probe.rs`.

## Data that comes with it

`data/makers.txt` says who made a network adapter. It is IEEE's public registry (MA-L, MA-M, MA-S) of
2026-12-25, taken from the npm package [oui-data](https://github.com/silverwind/oui-data) 2.1.89,
Copyright (c) silverwind, BSD 2-Clause; the full text is in [data/LICENSE](data/LICENSE).

License: MIT, see [LICENSE](LICENSE).
