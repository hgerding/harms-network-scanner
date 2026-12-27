# Harms Network Scanner

A complete network and port scanner in Rust with a desktop window, a scriptable command line and a
history that shows what changed. It follows the plan of the learning project one folder up;
the two share no code.

> Scan only networks you own or have written permission to test.

## Build and run

You need a current Rust toolchain. On Windows, run these in this folder:

```
cargo run --release                          # opens the window
cargo run --release -- scan 192.168.1.0/24   # scans from the terminal
```

The program ends up at `target/release/harms-network-scanner`. On Linux the window needs
the WebKitGTK, GTK 3 and libxdo development packages (`libwebkit2gtk-4.1-dev libgtk-3-dev libxdo-dev`
on Ubuntu).

| Build | Command |
|---|---|
| Everything | `cargo build --release` |
| Terminal only, no graphics dependencies | `cargo build --release --no-default-features` |
| With the SYN scanner (needs the Npcap SDK on Windows) | add `--features raw-scan` |

## What it does

- Reads blocks, netmasks, ranges, wildcards, lists, files and names, and shows what they cover before sending anything
- Finds hosts by ARP, ping and TCP, without administrator rights, and reports alive, down or unknown
- Scans TCP and UDP ports, IPv4 and IPv6, and reads greetings from open ports
- Optional SYN scan
- Saves every scan in SQLite with the settings used, and keeps partial results when stopped
- Compares two scans, only where both really looked
- Profiles, site labels, schedules, JSON and CSV

[docs/GUIDE.md](docs/GUIDE.md) explains all of it, and is built into the program (`guide`, or the Guide tab).

## Layout

| Path | What it is |
|---|---|
| `crates/harms-network-scanner-core/` | all scanning, storage and comparison; no user interface |
| `src/cli.rs` | the command line |
| `src/gui/` | the window (Dioxus) |

`cargo test --workspace` runs the tests, including real scans of sockets opened on this computer.

## License

MIT, see [LICENSE](LICENSE).
