# Harms Network Scanner Learn

A network and port scanner in Rust: Dioxus GUI, scriptable CLI, SQLite storage.

This is a project for learning Rust. The finished scanner is
[Harms Network Scanner](https://github.com/hgerding/harms-network-scanner); the two share no code.

**Status:** in development. Nothing scans anything yet -- currently at phase 1 of the
plan.

> Scan only networks you own or have written permission to test.

## Layout

This folder is the program folder, and the one you build from. It is developed on the branch `learn`,
which holds only this project: `git clone -b learn <url> harms-network-scanner-learn`. Paths below are
relative to it.

| Path | What it is |
|---|---|
| `Cargo.toml` | one manifest holding both `[package]` and `[workspace]` |
| `src/`, `crates/` | the binary, and the logic crates (`harms-network-scanner-learn-core`) |
| `harm - assets/` | non-code assets: icons, diagrams, captures |
