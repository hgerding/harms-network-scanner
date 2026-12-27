# Rules for this folder

This folder is separate from the learning project around it.

- Names: the package is `harms-network-scanner`, its library is
  `harms-network-scanner-core`.
- This is its own Cargo workspace. Run `cargo` from here.
- The core crate must not depend on Dioxus or know that a user interface exists.
- Results go to stdout, everything else to stderr.
- Entries in `MIGRATIONS` in `store.rs` are append-only.
- Text inputs in the window use `initial_value`. Controlled inputs lose letters when typing fast.
