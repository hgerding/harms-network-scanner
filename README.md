# Harms Network Scanner Learn

A network and port scanner in Rust: Dioxus GUI, scriptable CLI, SQLite storage.

This is the learning project. Two complete scanners sit beside it, each with its own README:
[harms-network-scanner](harms-network-scanner/README.md) and
[harms-network-scanner-windows-gui-only](harms-network-scanner-windows-gui-only/README.md).

**Status:** in development. Nothing scans anything yet -- currently at phase 1 of the
plan.

> Scan only networks you own or have written permission to test.

## Layout

This repo's root **is** the program folder, and that is the folder you build from. The GitHub
repository is still called `harms-network-scanner`, so clone it with
`git clone <url> harms-network-scanner-learn`. Paths below are relative to it.

| Path | What it is |
|---|---|
| `Cargo.toml` | one manifest holding both `[package]` and `[workspace]` |
| `src/`, `crates/` | the binary, and the logic crates (`harms-network-scanner-learn-core`) |
| `harm - assets/` | non-code assets: icons, diagrams, captures |
