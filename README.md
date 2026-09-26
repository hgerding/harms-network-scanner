# Harms Network Scanner

A network and port scanner in Rust: Dioxus GUI, scriptable CLI, SQLite storage.

**Status:** in development. Nothing scans anything yet -- currently at phase 1 of the
plan.

> Use only on networks you own or have written permission to test.

## Layout

This repo's root **is** the program folder, so a clone lands in `harms-network-scanner/`
and that is the folder you build from. Paths below are relative to it.

| Path | What it is |
|---|---|
| `Cargo.toml` | one manifest holding both `[package]` and `[workspace]` |
| `src/`, `crates/` | the binary, and the logic crates (`harms-network-scanner-core`) |
| `harm - assets/` | non-code assets: icons, diagrams, captures |
