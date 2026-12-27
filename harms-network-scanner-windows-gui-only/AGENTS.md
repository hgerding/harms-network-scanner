# Rules for this folder

This folder is separate from the learning project around it.

- At most ten crates in total, everything counted. There are two now. Do not add one without asking.
- This is its own Cargo workspace. Run `cargo` from here.
- The library (`src/lib.rs`) must not know that a user interface exists.
- Results go to stdout, everything else to stderr.
- Entries in `MIGRATIONS` in `store.rs` are append-only.
- Every `unsafe` block says why it is sound.
- Each page of the window has a topic with its name in `docs/GUIDE.md`; a test runs the guide's
  examples through the parser. Keep the guide in step with the program.
- Text from the network is cleaned before it is stored or shown.
- Check the window under both menu positions and at the smallest size.
