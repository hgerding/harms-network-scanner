# Rules for this folder

These rules are for the scanner in this folder. `harms-network-scanner-windows-gui-only/` has its own, and
nobody but its owner writes code in `harms-network-scanner-learn/`.

- Names: the package is `harms-network-scanner`, its library is
  `harms-network-scanner-core`.
- Every version that is handed out gets a new number, in `Cargo.toml` and in the core crate's.
- This is its own Cargo workspace. Run `cargo` from here.
- The core crate must not depend on Dioxus or know that a user interface exists.
- Results go to stdout, everything else to stderr.
- Entries in `MIGRATIONS` in `store.rs` are append-only.
- Text inputs in the window use `initial_value`. Controlled inputs lose letters when typing fast.
- Every text in the window goes through `t()` and stands in `languages/template.txt` and each language file
  there. `cargo test` names what is missing. Language files can come from anybody: show them only as text.
