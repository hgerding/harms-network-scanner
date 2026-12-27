# Harms Network Scanner Windows GUI Only

Finds the devices on a network and their open ports, remembers every scan, and shows what changed.
It has a window for Windows and a full command line.

Scan only networks you own or have written permission to test.

## Run it

Install Rust from <https://rustup.rs>, open a terminal in this folder, and type:

```
cargo run --release
```

The window opens. The finished program is `target\release\harms-network-scanner-windows-gui-only.exe`; you
can copy that one file anywhere. With a command it stays in the terminal:

```
cargo run --release -- scan 192.168.1.0/24
```

Everything else is in the guide: press F1 in the window, or read [docs/GUIDE.md](docs/GUIDE.md).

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
