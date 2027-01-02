# The crates of version 1

Version 1 is built from 353 crates on Windows. It asks for 23 of them by name in `Cargo.toml`; those bring
the others with them. The window alone (`dioxus`) accounts for 246: without it,
`cargo build --release --no-default-features` makes the command line with 107 crates.

- **Runs while compiling** marks crates with a build script or macro. Their code runs on the computer that
  compiles, so look at those first.
- Descriptions and licenses are what each crate says about itself. Exact versions and checksums are in
  `Cargo.lock`.
- This list was made on 2027-01-01. To see the current state: `cargo tree --workspace --edges normal,build`,
  and `cargo tree -i NAME` shows who brings a crate in. `cargo audit` reports known problems.

## Asked for by name

| Crate | What this program uses it for | Published by | License | Runs while compiling | Brings |
| --- | --- | --- | --- | --- | --- |
| dioxus 0.7.10 | The window: draws the pages in WebView2, the browser part of Windows | [DioxusLabs](https://github.com/DioxusLabs/dioxus) | MIT OR Apache-2.0 |  | 288 |
| clap 4.6.10 | Reads the command line and writes its help | [clap-rs](https://github.com/clap-rs/clap) | MIT OR Apache-2.0 |  | 20 |
| tokio-util 0.7.20 | Stopping a scan everywhere at once | [tokio-rs](https://github.com/tokio-rs/tokio) | MIT |  | 18 |
| futures 0.3.34 | Waiting for the first of several answers | [rust-lang](https://github.com/rust-lang/futures-rs) | MIT OR Apache-2.0 |  | 15 |
| chacha20poly1305 0.11.0 | Encrypts a file with scans when you give it a password | [RustCrypto](https://github.com/RustCrypto/AEADs) | Apache-2.0 OR MIT |  | 14 |
| argon2 0.6.0 | Turns that password into a key, slowly, so that guessing takes long | [RustCrypto](https://github.com/RustCrypto/password-hashes) | MIT OR Apache-2.0 |  | 10 |
| getrandom 0.3.4 | Random numbers from the system, for that encryption | [rust-random](https://github.com/rust-random/getrandom) | MIT OR Apache-2.0 | yes | 1 |
| tokio 1.55.0 | Runs thousands of connections at once | [tokio-rs](https://github.com/tokio-rs/tokio) | MIT |  | 15 |
| rusqlite 0.44.0 | The scan history. Contains the SQLite database itself, in C | [rusqlite](https://github.com/rusqlite/rusqlite) | MIT |  | 14 |
| chrono 0.4.46 | Dates and times | [chronotope](https://github.com/chronotope/chrono) | MIT OR Apache-2.0 |  | 10 |
| serde 1.0.230 | Turning data into text and back | [serde-rs](https://github.com/serde-rs/serde) | MIT OR Apache-2.0 | yes | 6 |
| toml 1.2.3+spec-1.1.0 | The settings file | [toml-rs](https://github.com/toml-rs/toml) | MIT OR Apache-2.0 |  | 6 |
| flate2 1.1.11 | The ZIP file with scans to send. The window needed it already, for images | [rust-lang](https://github.com/rust-lang/flate2-rs) | MIT OR Apache-2.0 |  | 5 |
| csv 1.4.0 | CSV output | [BurntSushi](https://github.com/BurntSushi/rust-csv) | Unlicense or MIT |  | 5 |
| thiserror 2.0.24 | Error messages of the scanner | [dtolnay](https://github.com/dtolnay/thiserror) | MIT OR Apache-2.0 | yes | 5 |
| directories 6.0.0 | Finds the folders for settings and history | [soc](https://github.com/soc/directories-rs) | MIT OR Apache-2.0 |  | 4 |
| serde_json 1.0.157 | JSON output, and parts of the history | [serde-rs](https://github.com/serde-rs/json) | MIT OR Apache-2.0 | yes | 4 |
| netdev 0.48.1 | Lists the network adapters | [shellrow](https://github.com/shellrow/netdev) | MIT | yes | 4 |
| socket2 0.6.7 | Network sockets with a chosen adapter | [rust-lang](https://github.com/rust-lang/socket2) | MIT OR Apache-2.0 |  | 2 |
| windows-sys 0.61.2 | Direct calls to Windows: ping, ARP, administrator check | [microsoft](https://github.com/microsoft/windows-rs) | MIT OR Apache-2.0 |  | 1 |
| windows 0.61.3 | Takes a file that is dropped on the window, also out of an email. The window uses it as well | [microsoft](https://github.com/microsoft/windows-rs) | MIT OR Apache-2.0 |  | 14 |
| windows-core 0.61.2 | The same: what `windows` needs to answer Windows | [microsoft](https://github.com/microsoft/windows-rs) | MIT OR Apache-2.0 |  | 9 |
| anyhow 1.0.105 | Error messages of the command line | [dtolnay](https://github.com/dtolnay/anyhow) | MIT OR Apache-2.0 | yes | 0 |

## Brought in by thiserror (1)

| Crate | What it says it is | Published by | License | Runs while compiling |
| --- | --- | --- | --- | --- |
| thiserror-impl 2.0.24 | Implementation detail of the `thiserror` crate | [dtolnay](https://github.com/dtolnay/thiserror) | MIT OR Apache-2.0 | yes |

## Brought in by serde_json (1)

| Crate | What it says it is | Published by | License | Runs while compiling |
| --- | --- | --- | --- | --- |
| zmij 1.0.23 | A double-to-string conversion algorithm based on Schubfach and xjb | [dtolnay](https://github.com/dtolnay/zmij) | MIT | yes |

## Brought in by chrono (2)

| Crate | What it says it is | Published by | License | Runs while compiling |
| --- | --- | --- | --- | --- |
| autocfg 1.5.2 | Automatic cfg for Rust compiler features | [cuviper](https://github.com/cuviper/autocfg) | Apache-2.0 OR MIT |  |
| num-traits 0.2.19 | Numeric traits for generic mathematics | [rust-num](https://github.com/rust-num/num-traits) | MIT OR Apache-2.0 | yes |

## Brought in by directories (2)

| Crate | What it says it is | Published by | License | Runs while compiling |
| --- | --- | --- | --- | --- |
| dirs-sys 0.5.0 | System-level helper functions for the dirs and directories crates. | [dirs-dev](https://github.com/dirs-dev/dirs-sys-rs) | MIT OR Apache-2.0 |  |
| option-ext 0.2.0 | Extends `Option` with additional operations | [soc](https://github.com/soc/option-ext.git) | MPL-2.0 |  |

## Brought in by netdev (2)

| Crate | What it says it is | Published by | License | Runs while compiling |
| --- | --- | --- | --- | --- |
| ipnet 2.12.3 | Provides types and useful methods for working with IPv4 and IPv6 network addresses, commonly… | [krisprice](https://github.com/krisprice/ipnet) | MIT OR Apache-2.0 |  |
| mac-addr 0.3.0 | Lightweight, no_std compatible MAC address library | [shellrow](https://github.com/shellrow/mac-addr) | MIT |  |

## Brought in by csv (3)

| Crate | What it says it is | Published by | License | Runs while compiling |
| --- | --- | --- | --- | --- |
| csv-core 0.1.13 | Bare bones CSV parsing with no_std support. | [BurntSushi](https://github.com/BurntSushi/rust-csv) | Unlicense or MIT |  |
| itoa 1.0.19 | Fast integer primitive to string conversion | [dtolnay](https://github.com/dtolnay/itoa) | MIT OR Apache-2.0 |  |
| ryu 1.0.23 | Fast floating point to string conversion | [dtolnay](https://github.com/dtolnay/ryu) | Apache-2.0 OR BSL-1.0 |  |

## Brought in by flate2 (5)

| Crate | What it says it is | Published by | License | Runs while compiling |
| --- | --- | --- | --- | --- |
| adler2 2.0.1 | A simple clean-room implementation of the Adler-32 checksum | [oyvindln](https://github.com/oyvindln/adler2) | 0BSD OR MIT OR Apache-2.0 |  |
| cfg-if 1.0.5 | A macro to ergonomically define an item depending on a large number of #[cfg] parameters.… | [rust-lang](https://github.com/rust-lang/cfg-if) | MIT OR Apache-2.0 |  |
| crc32fast 1.5.6 | Fast, SIMD-accelerated CRC32 (IEEE) checksum computation | [srijs](https://github.com/srijs/rust-crc32fast) | MIT OR Apache-2.0 | yes |
| miniz_oxide 0.9.1 | DEFLATE compression and decompression library rewritten in Rust based on miniz | [Frommi](https://github.com/Frommi/miniz_oxide/tree/master/miniz_oxide) | MIT OR Zlib OR Apache-2.0 |  |
| simd-adler32 0.3.10 | A SIMD-accelerated Adler-32 hash algorithm implementation. | [mcountryman](https://github.com/mcountryman/simd-adler32) | MIT |  |

## Brought in by toml (5)

| Crate | What it says it is | Published by | License | Runs while compiling |
| --- | --- | --- | --- | --- |
| serde_spanned 1.1.3 | Serde-compatible spanned Value | [toml-rs](https://github.com/toml-rs/toml) | MIT OR Apache-2.0 |  |
| toml_datetime 1.1.3+spec-1.1.0 | A TOML-compatible datetime type | [toml-rs](https://github.com/toml-rs/toml) | MIT OR Apache-2.0 |  |
| toml_parser 1.1.7+spec-1.1.0 | Yet another format-preserving TOML parser. | [toml-rs](https://github.com/toml-rs/toml) | MIT OR Apache-2.0 |  |
| toml_writer 1.2.0+spec-1.1.0 | A low-level interface for writing out TOML | [toml-rs](https://github.com/toml-rs/toml) | MIT OR Apache-2.0 |  |
| winnow 1.0.5 | A byte-oriented, zero-copy, parser combinators library | [winnow-rs](https://github.com/winnow-rs/winnow) | MIT |  |

## Brought in by futures (8)

| Crate | What it says it is | Published by | License | Runs while compiling |
| --- | --- | --- | --- | --- |
| futures-channel 0.3.34 | Channels for asynchronous communication using futures-rs. | [rust-lang](https://github.com/rust-lang/futures-rs) | MIT OR Apache-2.0 |  |
| futures-executor 0.3.34 | Executors for asynchronous tasks based on the futures-rs library. | [rust-lang](https://github.com/rust-lang/futures-rs) | MIT OR Apache-2.0 |  |
| futures-io 0.3.34 | The `AsyncRead`, `AsyncWrite`, `AsyncSeek`, and `AsyncBufRead` traits for the futures-rs library. | [rust-lang](https://github.com/rust-lang/futures-rs) | MIT OR Apache-2.0 |  |
| futures-macro 0.3.34 | The futures-rs procedural macro implementations. | [rust-lang](https://github.com/rust-lang/futures-rs) | MIT OR Apache-2.0 | yes |
| futures-task 0.3.34 | Tools for working with tasks. | [rust-lang](https://github.com/rust-lang/futures-rs) | MIT OR Apache-2.0 |  |
| futures-util 0.3.34 | Common utilities and extension traits for the futures-rs library. | [rust-lang](https://github.com/rust-lang/futures-rs) | MIT OR Apache-2.0 |  |
| memchr 2.8.4 | Provides extremely fast (uses SIMD on x86_64, aarch64 and wasm32) routines for 1, 2 or 3 byte… | [BurntSushi](https://github.com/BurntSushi/memchr) | Unlicense OR MIT |  |
| slab 0.4.12 | Pre-allocated storage for a uniform data type | [tokio-rs](https://github.com/tokio-rs/slab) | MIT |  |

## Brought in by tokio-util (9)

| Crate | What it says it is | Published by | License | Runs while compiling |
| --- | --- | --- | --- | --- |
| bytes 1.12.2 | Types and traits for working with bytes | [tokio-rs](https://github.com/tokio-rs/bytes) | MIT |  |
| futures-core 0.3.34 | The core traits and types in for the `futures` library. | [rust-lang](https://github.com/rust-lang/futures-rs) | MIT OR Apache-2.0 |  |
| futures-sink 0.3.34 | The asynchronous `Sink` trait for the futures-rs library. | [rust-lang](https://github.com/rust-lang/futures-rs) | MIT OR Apache-2.0 |  |
| mio 1.2.6 | Lightweight non-blocking I/O. | [tokio-rs](https://github.com/tokio-rs/mio) | MIT |  |
| pin-project-lite 0.2.19 | A lightweight version of pin-project written with declarative macros. | [taiki-e](https://github.com/taiki-e/pin-project-lite) | Apache-2.0 OR MIT |  |
| serde_core 1.0.230 | Serde traits only, with no support for derive -- use the `serde` crate instead | [serde-rs](https://github.com/serde-rs/serde) | MIT OR Apache-2.0 | yes |
| serde_derive 1.0.230 | Macros 1.1 implementation of #[derive(Serialize, Deserialize)] | [serde-rs](https://github.com/serde-rs/serde) | MIT OR Apache-2.0 | yes |
| tokio-macros 2.7.2 | Tokio's proc macros. | [tokio-rs](https://github.com/tokio-rs/tokio) | MIT | yes |
| windows-link 0.2.1 | Linking for Windows | [microsoft](https://github.com/microsoft/windows-rs) | MIT OR Apache-2.0 |  |

## Brought in by argon2 and chacha20poly1305 (16)

| Crate | What it says it is | Published by | License | Runs while compiling |
| --- | --- | --- | --- | --- |
| aead 0.6.1 | Traits for Authenticated Encryption with Associated Data (AEAD) algorithms, such as… | [RustCrypto](https://github.com/RustCrypto/traits) | MIT OR Apache-2.0 |  |
| base64ct 1.8.3 | Pure Rust implementation of Base64 (RFC 4648) which avoids any usages of… | [RustCrypto](https://github.com/RustCrypto/formats) | Apache-2.0 OR MIT |  |
| blake2 0.11.0 | BLAKE2 hash functions | [RustCrypto](https://github.com/RustCrypto/hashes) | MIT OR Apache-2.0 |  |
| block-buffer 0.12.3 | Buffer types for block processing of data | [RustCrypto](https://github.com/RustCrypto/utils) | MIT OR Apache-2.0 |  |
| chacha20 0.10.2 | The ChaCha20 stream cipher (RFC 8439) implemented in pure Rust using traits from the… | [RustCrypto](https://github.com/RustCrypto/stream-ciphers) | MIT OR Apache-2.0 |  |
| cipher 0.5.3 | Traits for describing block ciphers and stream ciphers | [RustCrypto](https://github.com/RustCrypto/traits) | MIT OR Apache-2.0 |  |
| cmov 0.5.4 | Conditional move CPU intrinsics which are guaranteed on major platforms (ARM32/ARM64,… | [RustCrypto](https://github.com/RustCrypto/utils) | Apache-2.0 OR MIT |  |
| cpufeatures 0.3.2 | Lightweight runtime CPU feature detection for aarch64, loongarch64, and x86/x86_64… | [RustCrypto](https://github.com/RustCrypto/utils) | MIT OR Apache-2.0 | yes |
| crypto-common 0.2.2 | Common traits used by cryptographic algorithms | [RustCrypto](https://github.com/RustCrypto/traits) | MIT OR Apache-2.0 |  |
| ctutils 0.4.9 | Constant-time utility library with selection and equality testing support targeting… | [RustCrypto](https://github.com/RustCrypto/utils) | Apache-2.0 OR MIT |  |
| digest 0.11.3 | Traits for cryptographic hash functions and message authentication codes | [RustCrypto](https://github.com/RustCrypto/traits) | MIT OR Apache-2.0 |  |
| hybrid-array 0.4.16 | Hybrid typenum-based and const generic array types designed to provide the… | [RustCrypto](https://github.com/RustCrypto/hybrid-array) | MIT OR Apache-2.0 |  |
| inout 0.2.6 | Custom reference types for code generic over in-place and buffer-to-buffer modes of… | [RustCrypto](https://github.com/RustCrypto/utils) | MIT OR Apache-2.0 |  |
| poly1305 0.9.1 | The Poly1305 universal hash function and message authentication code | [RustCrypto](https://github.com/RustCrypto/universal-hashes) | Apache-2.0 OR MIT |  |
| typenum 1.20.1 | Typenum is a Rust library for type-level numbers evaluated at compile time. It currently… | [paholg](https://github.com/paholg/typenum) | MIT OR Apache-2.0 |  |
| universal-hash 0.6.1 | Traits which describe the functionality of universal hash functions (UHFs) | [RustCrypto](https://github.com/RustCrypto/traits) | MIT OR Apache-2.0 |  |

## Brought in by rusqlite (13)

| Crate | What it says it is | Published by | License | Runs while compiling |
| --- | --- | --- | --- | --- |
| bitflags 2.13.2 | A macro to generate structures which behave like bitflags. | [bitflags](https://github.com/bitflags/bitflags) | MIT OR Apache-2.0 |  |
| cc 1.16.0 | A build-time dependency for Cargo build scripts to assist in invoking the native C compiler to… | [rust-lang](https://github.com/rust-lang/cc-rs) | MIT OR Apache-2.0 |  |
| fallible-iterator 0.3.0 | Fallible iterator traits | [sfackler](https://github.com/sfackler/rust-fallible-iterator) | MIT or Apache-2.0 |  |
| fallible-streaming-iterator 0.1.9 | Fallible streaming iteration | [sfackler](https://github.com/sfackler/fallible-streaming-iterator) | MIT or Apache-2.0 |  |
| find-msvc-tools 0.1.18 | Find windows-specific tools, read MSVC versions from the registry and from COM interfaces | [rust-lang](https://github.com/rust-lang/cc-rs) | MIT OR Apache-2.0 |  |
| foldhash 0.2.0 | A fast, non-cryptographic, minimally DoS-resistant hashing algorithm. | [orlp](https://github.com/orlp/foldhash) | Zlib |  |
| hashbrown 0.17.2 | A Rust port of Google's SwissTable hash map | [rust-lang](https://github.com/rust-lang/hashbrown) | MIT OR Apache-2.0 |  |
| hashlink 0.12.3 | HashMap-like containers that hold their key-value pairs in a user controllable order | [djc](https://github.com/djc/hashlink) | MIT OR Apache-2.0 |  |
| libsqlite3-sys 0.41.0 | Native bindings to the libsqlite3 library | [rusqlite](https://github.com/rusqlite/rusqlite) | MIT | yes |
| pkg-config 0.3.34 | A library to run the pkg-config system tool at build time in order to be used in Cargo build… | [rust-lang](https://github.com/rust-lang/pkg-config-rs) | MIT OR Apache-2.0 |  |
| shlex 2.0.1 | Split a string into shell words, like Python's shlex. | [comex](https://github.com/comex/rust-shlex) | MIT OR Apache-2.0 |  |
| smallvec 1.16.7 | 'Small vector' optimization: store up to a small number of items on the stack | [smallvec](https://github.com/smallvec/smallvec) | MIT OR Apache-2.0 |  |
| vcpkg 0.2.15 | A library to find native dependencies in a vcpkg tree at build time in order to be used in Cargo… | [mcgoo](https://github.com/mcgoo/vcpkg-rs) | MIT or Apache-2.0 |  |

## Brought in by clap (20)

| Crate | What it says it is | Published by | License | Runs while compiling |
| --- | --- | --- | --- | --- |
| anstream 1.0.1 | IO stream adapters for writing colored text that will gracefully degrade according to your… | [rust-cli](https://github.com/rust-cli/anstyle.git) | MIT OR Apache-2.0 |  |
| anstyle 1.0.15 | ANSI text styling | [rust-cli](https://github.com/rust-cli/anstyle.git) | MIT OR Apache-2.0 |  |
| anstyle-parse 1.0.1 | Parse ANSI Style Escapes | [rust-cli](https://github.com/rust-cli/anstyle.git) | MIT OR Apache-2.0 |  |
| anstyle-query 1.1.6 | Look up colored console capabilities | [rust-cli](https://github.com/rust-cli/anstyle.git) | MIT OR Apache-2.0 |  |
| anstyle-wincon 3.0.12 | Styling legacy Windows terminals | [rust-cli](https://github.com/rust-cli/anstyle.git) | MIT OR Apache-2.0 |  |
| clap_builder 4.6.10 | A simple to use, efficient, and full-featured Command Line Argument Parser | [clap-rs](https://github.com/clap-rs/clap) | MIT OR Apache-2.0 |  |
| clap_derive 4.6.9 | Parse command line argument by defining a struct, derive crate. | [clap-rs](https://github.com/clap-rs/clap) | MIT OR Apache-2.0 | yes |
| clap_lex 1.1.2 | Minimal, flexible command line parser | [clap-rs](https://github.com/clap-rs/clap) | MIT OR Apache-2.0 |  |
| colorchoice 1.0.6 | Global override of color control | [rust-cli](https://github.com/rust-cli/anstyle.git) | MIT OR Apache-2.0 |  |
| heck 0.5.0 | heck is a case conversion library. | [withoutboats](https://github.com/withoutboats/heck) | MIT OR Apache-2.0 |  |
| is_terminal_polyfill 1.70.2 | Polyfill for `is_terminal` stdlib feature for use with older MSRVs | [polyfill-rs](https://github.com/polyfill-rs/is_terminal_polyfill) | MIT OR Apache-2.0 |  |
| once_cell_polyfill 1.70.2 | Polyfill for `OnceCell` stdlib feature for use with older MSRVs | [polyfill-rs](https://github.com/polyfill-rs/once_cell_polyfill) | MIT OR Apache-2.0 |  |
| proc-macro2 1.0.112 | A substitute implementation of the compiler's `proc_macro` API to decouple token-based libraries… | [dtolnay](https://github.com/dtolnay/proc-macro2) | MIT OR Apache-2.0 | yes |
| quote 1.0.47 | Quasi-quoting macro quote!(...) | [dtolnay](https://github.com/dtolnay/quote) | MIT OR Apache-2.0 | yes |
| strsim 0.11.1 | Implementations of string similarity metrics. Includes Hamming, Levenshtein, OSA,… | [rapidfuzz](https://github.com/rapidfuzz/strsim-rs) | MIT |  |
| syn 3.0.10 | Parser for Rust source code | [dtolnay](https://github.com/dtolnay/syn) | MIT OR Apache-2.0 |  |
| unicode-ident 1.0.27 | Determine whether characters have the XID_Start or XID_Continue properties according to Unicode… | [dtolnay](https://github.com/dtolnay/unicode-ident) | (MIT OR Apache-2.0) AND Unicode-3.0 |  |
| utf8parse 0.2.2 | Table-driven UTF-8 parser | [alacritty](https://github.com/alacritty/vte) | Apache-2.0 OR MIT |  |
| windows-link 0.101.0 | Linking for Windows | [microsoft](https://github.com/microsoft/windows-rs) | MIT OR Apache-2.0 |  |
| windows-sys 0.101.0 | Rust for Windows | [microsoft](https://github.com/microsoft/windows-rs) | MIT OR Apache-2.0 |  |

## Brought in by dioxus (245)

| Crate | What it says it is | Published by | License | Runs while compiling |
| --- | --- | --- | --- | --- |
| aligned 0.4.3 | A newtype with alignment of at least `A` bytes | [rust-embedded-community](https://github.com/rust-embedded-community/aligned) | MIT OR Apache-2.0 |  |
| aligned-vec 0.6.4 | Aligned vector and box containers | [sarah-ek](https://github.com/sarah-ek/aligned-vec) | MIT |  |
| arg_enum_proc_macro 0.3.4 | A procedural macro compatible with clap arg_enum | [lu-zero](https://github.com/lu-zero/arg_enum_proc_macro) | MIT | yes |
| arrayvec 0.7.9 | A vector with fixed capacity, backed by an array (it can be stored on the stack too). Implements… | [bluss](https://github.com/bluss/arrayvec) | MIT OR Apache-2.0 |  |
| as-slice 0.2.1 | `AsSlice` and `AsMutSlice` traits | [japaric](https://github.com/japaric/as-slice) | MIT OR Apache-2.0 |  |
| async-trait 0.1.95 | Type erasure for async trait methods | [dtolnay](https://github.com/dtolnay/async-trait) | MIT OR Apache-2.0 | yes |
| av-scenechange 0.14.1 | Estimates frames in a video where a scenecut would be ideal | [rust-av](https://github.com/rust-av/av-scenechange) | MIT | yes |
| av1-grain 0.2.5 | Helpers for generating and parsing AV1 film grain data | [rust-av](https://github.com/rust-av/av1-grain) | BSD-2-Clause |  |
| avif-serialize 0.8.9 | Minimal writer for AVIF header structure (MPEG/HEIF/MIAF/ISO-BMFF) | [kornelski](https://github.com/kornelski/avif-serialize) | BSD-3-Clause |  |
| base64 0.22.1 | encodes and decodes base64 as bytes or utf8 | [marshallpierce](https://github.com/marshallpierce/rust-base64) | MIT OR Apache-2.0 |  |
| bit_field 0.10.4 | Simple bit field trait providing get_bit, get_bits, set_bit, and set_bits methods for Rust's… | [phil-opp](https://github.com/phil-opp/rust-bit-field) | MIT OR Apache-2.0 |  |
| bitstream-io 4.10.0 | Library for reading/writing un-aligned values from/to streams in big-endian and little-endian… | [tuffy](https://github.com/tuffy/bitstream-io) | MIT or Apache-2.0 |  |
| block-buffer 0.10.4 | Buffer type for block processing of data | [RustCrypto](https://github.com/RustCrypto/utils) | MIT OR Apache-2.0 |  |
| built 0.8.1 | Provides a crate with information from the time it was built. | [lukaslueg](https://github.com/lukaslueg/built) | MIT |  |
| bytemuck 1.25.2 | A crate for mucking around with piles of bytes. | [Lokathor](https://github.com/Lokathor/bytemuck) | Zlib OR Apache-2.0 OR MIT |  |
| byteorder 1.5.1 | Library for reading/writing numbers in big-endian and little-endian. | [BurntSushi](https://github.com/BurntSushi/byteorder) | Unlicense OR MIT |  |
| byteorder-lite 0.1.0 | Library for reading/writing numbers in big-endian and little-endian. | [image-rs](https://github.com/image-rs/byteorder-lite) | Unlicense OR MIT |  |
| cfb 0.7.3 | Read/write Compound File Binary (structured storage) files | [mdsteele](https://github.com/mdsteele/rust-cfb) | MIT |  |
| color_quant 1.1.0 | Color quantization library to reduce n colors to 256 colors. | [image-rs](https://github.com/image-rs/color_quant.git) | MIT |  |
| const-serialize 0.7.2 | A serialization framework that works in const contexts | [dioxuslabs](https://github.com/dioxuslabs/dioxus) | MIT OR Apache-2.0 |  |
| const-serialize 0.8.0-alpha.0 | A serialization framework that works in const contexts | [dioxuslabs](https://github.com/dioxuslabs/dioxus) | MIT OR Apache-2.0 |  |
| const-serialize-macro 0.7.2 | A macro to derive const serialize | [dioxuslabs](https://github.com/dioxuslabs/dioxus) | MIT OR Apache-2.0 | yes |
| const-serialize-macro 0.8.0-alpha.4 | A macro to derive const serialize | [dioxuslabs](https://github.com/dioxuslabs/dioxus) | MIT OR Apache-2.0 | yes |
| const_format 0.2.37 | Compile-time string formatting | [rodrimati1992](https://github.com/rodrimati1992/const_format_crates) | Zlib |  |
| const_format_proc_macros 0.2.37 | Implementation detail of the `const_format` crate | [rodrimati1992](https://github.com/rodrimati1992/const_format_crates) | Zlib | yes |
| convert_case 0.8.0 | Convert strings into any case | [rutrum](https://github.com/rutrum/convert-case) | MIT |  |
| cookie 0.18.4 | HTTP cookie parsing and cookie jar management. Supports signed and private (encrypted,… | [SergioBenitez](https://github.com/SergioBenitez/cookie-rs) | MIT OR Apache-2.0 | yes |
| cpufeatures 0.2.17 | Lightweight runtime CPU feature detection for aarch64, loongarch64, and x86/x86_64 targets, with… | [RustCrypto](https://github.com/RustCrypto/utils) | MIT OR Apache-2.0 |  |
| crossbeam-channel 0.5.17 | Multi-producer multi-consumer channels for message passing | [crossbeam-rs](https://github.com/crossbeam-rs/crossbeam) | MIT OR Apache-2.0 |  |
| crossbeam-deque 0.8.8 | Concurrent work-stealing deque | [crossbeam-rs](https://github.com/crossbeam-rs/crossbeam) | MIT OR Apache-2.0 | yes |
| crossbeam-epoch 0.9.21 | Epoch-based garbage collection | [crossbeam-rs](https://github.com/crossbeam-rs/crossbeam) | MIT OR Apache-2.0 | yes |
| crossbeam-utils 0.8.23 | Utilities for concurrent programming | [crossbeam-rs](https://github.com/crossbeam-rs/crossbeam) | MIT OR Apache-2.0 | yes |
| crypto-common 0.1.7 | Common cryptographic traits | [RustCrypto](https://github.com/RustCrypto/traits) | MIT OR Apache-2.0 |  |
| darling 0.21.3 | A proc-macro library for reading attributes into structs when implementing custom derives. | [TedDriggs](https://github.com/TedDriggs/darling) | MIT |  |
| darling_core 0.21.3 | Helper crate for proc-macro library for reading attributes into structs when implementing custom… | [TedDriggs](https://github.com/TedDriggs/darling) | MIT |  |
| darling_macro 0.21.3 | Internal support for a proc-macro library for reading attributes into structs when implementing… | [TedDriggs](https://github.com/TedDriggs/darling) | MIT | yes |
| data-encoding 2.11.1 | Efficient and customizable data-encoding functions like base64, base32, and hex | [ia0](https://github.com/ia0/data-encoding) | MIT |  |
| deranged 0.5.9 | Ranged integers | [jhpratt](https://github.com/jhpratt/deranged) | MIT OR Apache-2.0 |  |
| digest 0.10.7 | Traits for cryptographic hash functions and message authentication codes | [RustCrypto](https://github.com/RustCrypto/traits) | MIT OR Apache-2.0 |  |
| dioxus-asset-resolver 0.7.12 | Cross-platform asset resolver for manganis and dioxus | [DioxusLabs](https://github.com/DioxusLabs/dioxus) | MIT OR Apache-2.0 |  |
| dioxus-cli-config 0.7.10 | CLI Configuration for dioxus-cli | [DioxusLabs](https://github.com/DioxusLabs/dioxus) | MIT OR Apache-2.0 |  |
| dioxus-config-macro 0.7.10 | Configuration macros for Dioxus | [DioxusLabs](https://github.com/DioxusLabs/dioxus) | MIT OR Apache-2.0 | yes |
| dioxus-config-macros 0.7.10 | Macros used internally by codegen | [DioxusLabs](https://github.com/DioxusLabs/dioxus) | MIT OR Apache-2.0 |  |
| dioxus-core 0.7.10 | Build fullstack web, desktop, and mobile apps with a single codebase. | [DioxusLabs](https://github.com/DioxusLabs/dioxus) | MIT OR Apache-2.0 |  |
| dioxus-core-macro 0.7.10 | Core macro for Dioxus Virtual DOM | [DioxusLabs](https://github.com/DioxusLabs/dioxus) | MIT OR Apache-2.0 | yes |
| dioxus-core-types 0.7.10 | CLI Configuration for dioxus-cli | [DioxusLabs](https://github.com/DioxusLabs/dioxus) | MIT OR Apache-2.0 |  |
| dioxus-desktop 0.7.10 | WebView renderer for Dioxus | [DioxusLabs](https://github.com/DioxusLabs/dioxus) | MIT OR Apache-2.0 | yes |
| dioxus-devtools 0.7.10 | Hot reloading utilities for Dioxus | [DioxusLabs](https://github.com/DioxusLabs/dioxus) | MIT OR Apache-2.0 |  |
| dioxus-devtools-types 0.7.10 | CLI Configuration for dioxus-cli | [DioxusLabs](https://github.com/DioxusLabs/dioxus) | MIT OR Apache-2.0 |  |
| dioxus-document 0.7.10 | CLI Configuration for dioxus-cli | [DioxusLabs](https://github.com/DioxusLabs/dioxus) | MIT OR Apache-2.0 | yes |
| dioxus-history 0.7.10 | History provider for dioxus | [DioxusLabs](https://github.com/DioxusLabs/dioxus) | MIT OR Apache-2.0 |  |
| dioxus-hooks 0.7.10 | Basic useful hooks for Dioxus. | [DioxusLabs](https://github.com/DioxusLabs/dioxus) | MIT OR Apache-2.0 |  |
| dioxus-html 0.7.10 | HTML Element pack for Dioxus - a concurrent renderer-agnostic Virtual DOM for interactive user… | [DioxusLabs](https://github.com/DioxusLabs/dioxus) | MIT OR Apache-2.0 |  |
| dioxus-html-internal-macro 0.7.10 | HTML function macros for Dioxus | [DioxusLabs](https://github.com/DioxusLabs/dioxus) | MIT OR Apache-2.0 | yes |
| dioxus-interpreter-js 0.7.10 | JS Interpreter for Dioxus - a concurrent renderer-agnostic Virtual DOM for interactive user… | [DioxusLabs](https://github.com/DioxusLabs/dioxus) | MIT OR Apache-2.0 | yes |
| dioxus-logger 0.7.10 | A logging utility to provide a standard interface whether you're targeting web desktop,… | [dioxuslabs](https://github.com/dioxuslabs/dioxus) | MIT |  |
| dioxus-rsx 0.7.10 | Core functionality for Dioxus - a concurrent renderer-agnostic Virtual DOM for interactive user… | [DioxusLabs](https://github.com/DioxusLabs/dioxus) | MIT OR Apache-2.0 |  |
| dioxus-signals 0.7.10 | Reactivie signals for Dioxus: Build fullstack web, desktop, and mobile apps with a single codebase. | [DioxusLabs](https://github.com/DioxusLabs/dioxus) | MIT OR Apache-2.0 |  |
| dioxus-stores 0.7.10 | Server function macros for Dioxus | [DioxusLabs](https://github.com/DioxusLabs/dioxus) | MIT OR Apache-2.0 |  |
| dioxus-stores-macro 0.7.10 | Server function macros for Dioxus | [DioxusLabs](https://github.com/DioxusLabs/dioxus) | MIT OR Apache-2.0 | yes |
| displaydoc 0.2.7 | A derive macro for implementing the display Trait via a doc comment and string interpolation | [yaahc](https://github.com/yaahc/displaydoc) | MIT OR Apache-2.0 | yes |
| dpi 0.1.2 | Types for handling UI scaling | [rust-windowing](https://github.com/rust-windowing/winit) | Apache-2.0 AND MIT |  |
| dunce 1.0.5 | Normalize Windows paths to the most compatible format, avoiding UNC where possible | [kornelski](https://gitlab.com/kornelski/dunce) | CC0-1.0 OR MIT-0 OR Apache-2.0 |  |
| either 1.19.0 | The enum `Either` with variants `Left` and `Right` is a general purpose sum type with two cases. | [rayon-rs](https://github.com/rayon-rs/either) | MIT OR Apache-2.0 |  |
| enumset 1.1.15 | A library for creating compact sets of enums. | [Lymia](https://github.com/Lymia/enumset) | MIT or Apache-2.0 |  |
| enumset_derive 0.15.1 | An internal helper crate for enumset. Not public API. | [Lymia](https://github.com/Lymia/enumset) | MIT or Apache-2.0 | yes |
| equator 0.4.2 | Composable assertion library | [sarah-ek](https://github.com/sarah-ek/equator) | MIT |  |
| equator-macro 0.4.2 | Composable assertion library | [sarah-ek](https://github.com/sarah-ek/equator) | MIT | yes |
| euclid 0.22.14 | Geometry primitives | [servo](https://github.com/servo/euclid) | MIT OR Apache-2.0 |  |
| exr 1.74.3 | Read and write OpenEXR files without any unsafe code | [johannesvollmer](https://github.com/johannesvollmer/exrs) | BSD-3-Clause |  |
| fax 0.2.7 | Decoder and Encoder for CCITT Group 3 and 4 bi-level image encodings used by fax machines TIFF… | [pdf-rs](https://github.com/pdf-rs/fax) | MIT |  |
| fdeflate 0.3.7 | Fast specialized deflate implementation | [image-rs](https://github.com/image-rs/fdeflate) | MIT OR Apache-2.0 |  |
| fnv 1.0.7 | Fowler–Noll–Vo hash function | [servo](https://github.com/servo/rust-fnv) | Apache-2.0 or MIT |  |
| form_urlencoded 1.2.3 | Parser and serializer for the application/x-www-form-urlencoded syntax, as used by HTML forms. | [servo](https://github.com/servo/rust-url) | MIT OR Apache-2.0 |  |
| generational-box 0.7.10 | A box backed by a generational runtime | [DioxusLabs](https://github.com/DioxusLabs/dioxus) | MIT OR Apache-2.0 |  |
| generic-array 0.14.7 | Generic types implementing functionality of arrays | [fizyk20](https://github.com/fizyk20/generic-array.git) | MIT | yes |
| gif 0.14.2 | GIF de- and encoder | [image-rs](https://github.com/image-rs/image-gif) | MIT OR Apache-2.0 |  |
| global-hotkey 0.7.0 | Global hotkeys for Desktop Applications | [amrbashir](https://github.com/amrbashir/global-hotkey) | Apache-2.0 OR MIT |  |
| half 2.7.1 | Half-precision floating point f16 and bf16 types for Rust implementing the IEEE 754-2008… | [VoidStarKat](https://github.com/VoidStarKat/half-rs) | MIT OR Apache-2.0 |  |
| http 1.6.0 | A set of types for representing HTTP requests and responses. | [hyperium](https://github.com/hyperium/http) | MIT OR Apache-2.0 |  |
| httparse 1.10.1 | A tiny, safe, speedy, zero-copy HTTP/1.x parser. | [seanmonstar](https://github.com/seanmonstar/httparse) | MIT OR Apache-2.0 | yes |
| icu_collections 2.4.0 | Collection of API for use in ICU libraries. | [unicode-org](https://github.com/unicode-org/icu4x) | Unicode-3.0 |  |
| icu_locale_core 2.4.0 | API for managing Unicode Language and Locale Identifiers | [unicode-org](https://github.com/unicode-org/icu4x) | Unicode-3.0 |  |
| icu_normalizer 2.4.0 | API for normalizing text into Unicode Normalization Forms | [unicode-org](https://github.com/unicode-org/icu4x) | Unicode-3.0 |  |
| icu_normalizer_data 2.4.0 | Data for the icu_normalizer crate | [unicode-org](https://github.com/unicode-org/icu4x) | Unicode-3.0 | yes |
| icu_properties 2.4.0 | Definitions for Unicode properties | [unicode-org](https://github.com/unicode-org/icu4x) | Unicode-3.0 |  |
| icu_properties_data 2.4.0 | Data for the icu_properties crate | [unicode-org](https://github.com/unicode-org/icu4x) | Unicode-3.0 | yes |
| icu_provider 2.4.0 | Trait and struct definitions for the ICU data provider | [unicode-org](https://github.com/unicode-org/icu4x) | Unicode-3.0 |  |
| ident_case 1.0.1 | Utility for applying case rules to Rust identifiers. | [TedDriggs](https://github.com/TedDriggs/ident_case) | MIT or Apache-2.0 |  |
| idna 1.1.0 | IDNA (Internationalizing Domain Names in Applications) and Punycode. | [servo](https://github.com/servo/rust-url) | MIT OR Apache-2.0 |  |
| idna_adapter 1.2.2 | Back end adapter for idna | [hsivonen](https://github.com/hsivonen/idna_adapter) | Apache-2.0 OR MIT |  |
| image 0.25.10 | Imaging library. Provides basic image processing and encoders/decoders for common image formats. | [image-rs](https://github.com/image-rs/image) | MIT OR Apache-2.0 |  |
| image-webp 0.2.5 | WebP encoding and decoding in pure Rust | [image-rs](https://github.com/image-rs/image-webp) | MIT OR Apache-2.0 |  |
| imgref 1.12.3 | A basic 2-dimensional slice for safe and convenient handling of pixel buffers with width, height… | [kornelski](https://github.com/kornelski/imgref) | CC0-1.0 OR Apache-2.0 |  |
| infer 0.19.0 | Small crate to infer file type based on magic number signatures | [bojand](https://github.com/bojand/infer) | MIT |  |
| itertools 0.14.0 | Extra iterator adaptors, iterator methods, free functions, and macros. | [rust-itertools](https://github.com/rust-itertools/itertools) | MIT OR Apache-2.0 |  |
| keyboard-types 0.7.0 | Contains types to define keyboard related events. | [pyfisch](https://github.com/pyfisch/keyboard-types) | MIT OR Apache-2.0 |  |
| konst 0.2.20 | Const equivalents of std functions, compile-time comparison, and parsing | [rodrimati1992](https://github.com/rodrimati1992/konst) | Zlib |  |
| konst_macro_rules 0.2.19 | Implementation detail of the konst crate | [rodrimati1992](https://github.com/rodrimati1992/konst) | Zlib |  |
| lazy-js-bundle 0.7.10 | A codegen library to bundle TypeScript into JavaScript without requiring a bundler to be installed | [DioxusLabs](https://github.com/DioxusLabs/dioxus) | MIT OR Apache-2.0 |  |
| lazy_static 1.5.1 | A macro for declaring lazily evaluated statics in Rust. | [rust-lang-nursery](https://github.com/rust-lang-nursery/lazy-static.rs) | MIT OR Apache-2.0 |  |
| lebe 0.5.3 | Tiny, dead simple, high performance endianness conversions with a generic API | [johannesvollmer](https://github.com/johannesvollmer/lebe) | BSD-3-Clause |  |
| libc 0.2.192 | Raw FFI bindings to platform libraries like libc. | [rust-lang](https://github.com/rust-lang/libc) | MIT OR Apache-2.0 | yes |
| libloading 0.8.9 | Bindings around the platform's dynamic library loading primitives with greatly improved memory… | [nagisa](https://github.com/nagisa/rust_libloading) | ISC |  |
| litemap 0.8.3 | A key-value Map implementation based on a flat, sorted Vec. | [unicode-org](https://github.com/unicode-org/icu4x) | Unicode-3.0 |  |
| lock_api 0.4.14 | Wrappers to create fully-featured Mutex and RwLock types. Compatible with no_std. | [Amanieu](https://github.com/Amanieu/parking_lot) | MIT OR Apache-2.0 |  |
| log 0.4.35 | A lightweight logging facade for Rust | [rust-lang](https://github.com/rust-lang/log) | MIT OR Apache-2.0 |  |
| longest-increasing-subsequence 0.1.0 | Find a longest increasing subsequence of some input sequence | [fitzgen](https://github.com/fitzgen/longest-increasing-subsequence) | MIT or Apache-2.0 |  |
| loop9 0.1.5 | Tiny helper function to visit every pixel in the image together with its neighboring pixels.… | [kornelski](https://gitlab.com/kornelski/loop9.git) | MIT |  |
| macro-string 0.1.4 | Eager evaluation of macros like `concat!` and `env!` | [dtolnay](https://github.com/dtolnay/macro-string) | MIT OR Apache-2.0 |  |
| manganis 0.7.10 | Ergonomic, automatic, cross crate asset collection and optimization | [DioxusLabs](https://github.com/DioxusLabs/dioxus/tree/main/packages/manganis/manganis) | MIT OR Apache-2.0 |  |
| manganis-core 0.7.10 | core for manganis | [DioxusLabs](https://github.com/DioxusLabs/dioxus/tree/main/packages/manganis/manganis-core) | MIT OR Apache-2.0 |  |
| manganis-macro 0.7.10 | Ergonomic, automatic, cross crate asset collection and optimization | [DioxusLabs](https://github.com/DioxusLabs/dioxus/tree/main/packages/manganis/manganis-macro) | MIT OR Apache-2.0 | yes |
| matchers 0.2.0 | Regex matching on character and byte streams. | [hawkw](https://github.com/hawkw/matchers) | MIT |  |
| maybe-rayon 0.1.1 | Either acts as rayon or creates a single-threaded facade | [shssoichiro](https://github.com/shssoichiro/maybe-rayon) | MIT |  |
| memmap2 0.9.12 | Cross-platform Rust API for memory-mapped file IO | [RazrFalcon](https://github.com/RazrFalcon/memmap2-rs) | MIT OR Apache-2.0 |  |
| miniz_oxide 0.8.9 | DEFLATE compression and decompression library rewritten in Rust based on miniz | [Frommi](https://github.com/Frommi/miniz_oxide/tree/master/miniz_oxide) | MIT OR Zlib OR Apache-2.0 |  |
| moxcms 0.8.2 | Simple Color Management in Rust | [awxkee](https://github.com/awxkee/moxcms.git) | BSD-3-Clause OR Apache-2.0 |  |
| muda 0.17.2 | Menu Utilities for Desktop Applications | [tauri-apps](https://github.com/tauri-apps/muda) | Apache-2.0 OR MIT |  |
| multiversion 0.8.1 | Easy function multiversioning | [calebzulawski](https://github.com/calebzulawski/multiversion) | MIT OR Apache-2.0 |  |
| multiversion-macros 0.8.1 | Implementation crate for multiversion | [calebzulawski](https://github.com/calebzulawski/multiversion) | MIT OR Apache-2.0 | yes |
| native-tls 0.2.18 | A wrapper over a platform's native TLS implementation | [rust-native-tls](https://github.com/rust-native-tls/rust-native-tls) | MIT OR Apache-2.0 | yes |
| new_debug_unreachable 1.0.6 | panic in debug, intrinsics::unreachable() in release (fork of debug_unreachable) | [mbrubeck](https://github.com/mbrubeck/rust-debug-unreachable) | MIT |  |
| no_std_io2 0.9.4 | The bare essentials of std::io for use in no_std. Alloc support is optional. | [wcampbell0x2a](https://github.com/wcampbell0x2a/no-std-io2) | Apache-2.0 OR MIT |  |
| nom 8.0.0 | A byte-oriented, zero-copy, parser combinators library | [rust-bakery](https://github.com/rust-bakery/nom) | MIT |  |
| noop_proc_macro 0.3.0 | No-op proc_macro, literally does nothing | [lu-zero](https://github.com/lu-zero/noop_proc_macro) | MIT | yes |
| num-bigint 0.4.8 | Big integer implementation for Rust | [rust-num](https://github.com/rust-num/num-bigint) | MIT OR Apache-2.0 |  |
| num-conv 0.2.2 | `num_conv` is a crate to convert between integer types without using `as` casts. This provides… | [jhpratt](https://github.com/jhpratt/num-conv) | MIT OR Apache-2.0 |  |
| num-derive 0.4.2 | Numeric syntax extensions | [rust-num](https://github.com/rust-num/num-derive) | MIT OR Apache-2.0 | yes |
| num-integer 0.1.47 | Integer traits and functions | [rust-num](https://github.com/rust-num/num-integer) | MIT OR Apache-2.0 |  |
| num-rational 0.4.2 | Rational numbers implementation for Rust | [rust-num](https://github.com/rust-num/num-rational) | MIT OR Apache-2.0 |  |
| once_cell 1.21.4 | Single assignment cells and lazy values. | [matklad](https://github.com/matklad/once_cell) | MIT OR Apache-2.0 |  |
| parking_lot 0.12.5 | More compact and efficient implementations of the standard synchronization primitives. | [Amanieu](https://github.com/Amanieu/parking_lot) | MIT OR Apache-2.0 |  |
| parking_lot_core 0.9.12 | An advanced API for creating custom synchronization primitives. | [Amanieu](https://github.com/Amanieu/parking_lot) | MIT OR Apache-2.0 | yes |
| paste 1.0.15 | Macros for all your token pasting needs | [dtolnay](https://github.com/dtolnay/paste) | MIT OR Apache-2.0 | yes |
| pastey 0.1.1 | Macros for all your token pasting needs. Successor of paste. | [as1100k](https://github.com/as1100k/pastey) | MIT OR Apache-2.0 | yes |
| percent-encoding 2.3.2 | Percent encoding and decoding | [servo](https://github.com/servo/rust-url) | MIT OR Apache-2.0 |  |
| pin-project 1.2.0 | A crate for safe and ergonomic pin-projection. | [taiki-e](https://github.com/taiki-e/pin-project) | Apache-2.0 OR MIT |  |
| pin-project-internal 1.2.0 | Implementation detail of the `pin-project` crate. | [taiki-e](https://github.com/taiki-e/pin-project) | Apache-2.0 OR MIT | yes |
| png 0.18.1 | PNG decoding and encoding library in pure Rust | [image-rs](https://github.com/image-rs/image-png) | MIT OR Apache-2.0 |  |
| potential_utf 0.1.6 | Unvalidated string and character types | [unicode-org](https://github.com/unicode-org/icu4x) | Unicode-3.0 |  |
| powerfmt 0.2.1 | `powerfmt` is a library that provides utilities for formatting values. This crate makes it… | [jhpratt](https://github.com/jhpratt/powerfmt) | MIT OR Apache-2.0 |  |
| ppv-lite86 0.2.21 | Cross-platform cryptography-oriented low-level SIMD library. | [cryptocorrosion](https://github.com/cryptocorrosion/cryptocorrosion) | MIT OR Apache-2.0 |  |
| proc-macro2-diagnostics 0.10.1 | Diagnostics for proc-macro2. | [SergioBenitez](https://github.com/SergioBenitez/proc-macro2-diagnostics) | MIT or Apache-2.0 | yes |
| profiling 1.0.18 | This crate provides a very thin abstraction over other profiler crates. | [aclysma](https://github.com/aclysma/profiling) | MIT OR Apache-2.0 |  |
| profiling-procmacros 1.0.18 | This crate provides a very thin abstraction over other profiler crates. | [aclysma](https://github.com/aclysma/profiling) | MIT OR Apache-2.0 | yes |
| pxfm 0.2.4 | Fast and accurate math | [awxkee](https://github.com/awxkee/pxfm) | BSD-3-Clause OR Apache-2.0 |  |
| qoi 0.4.1 | VERY fast encoder/decoder for QOI (Quite Okay Image) format | [aldanor](https://github.com/aldanor/qoi-rust) | MIT or Apache-2.0 |  |
| quick-error 2.0.1 | A macro which makes error types pleasant to write. | [tailhook](http://github.com/tailhook/quick-error) | MIT or Apache-2.0 |  |
| rand 0.9.5 | Random number generators and other randomness functionality. | [rust-random](https://github.com/rust-random/rand) | MIT OR Apache-2.0 |  |
| rand_chacha 0.9.0 | ChaCha random number generator | [rust-random](https://github.com/rust-random/rand) | MIT OR Apache-2.0 |  |
| rand_core 0.9.5 | Core random number generator traits and tools for implementation. | [rust-random](https://github.com/rust-random/rand) | MIT OR Apache-2.0 |  |
| rav1e 0.8.1 | The fastest and safest AV1 encoder | [xiph](https://github.com/xiph/rav1e) | BSD-2-Clause | yes |
| ravif 0.13.0 | rav1e-based pure Rust library for encoding images in AVIF format (powers the `cavif` tool) | [kornelski](https://github.com/kornelski/cavif-rs) | BSD-3-Clause |  |
| raw-window-handle 0.5.2 | Interoperability library for Rust Windowing applications. | [rust-windowing](https://github.com/rust-windowing/raw-window-handle) | MIT OR Apache-2.0 OR Zlib |  |
| raw-window-handle 0.6.2 | Interoperability library for Rust Windowing applications. | [rust-windowing](https://github.com/rust-windowing/raw-window-handle) | MIT OR Apache-2.0 OR Zlib |  |
| rayon 1.12.0 | Simple work-stealing parallelism for Rust | [rayon-rs](https://github.com/rayon-rs/rayon) | MIT OR Apache-2.0 |  |
| rayon-core 1.13.0 | Core APIs for Rayon | [rayon-rs](https://github.com/rayon-rs/rayon) | MIT OR Apache-2.0 | yes |
| regex-automata 0.4.19 | Automata construction and matching using regular expressions. | [rust-lang](https://github.com/rust-lang/regex) | MIT OR Apache-2.0 |  |
| regex-syntax 0.8.12 | A regular expression parser. | [rust-lang](https://github.com/rust-lang/regex) | MIT OR Apache-2.0 |  |
| rfd 0.17.2 | Rusty File Dialog | [PolyMeilex](https://github.com/PolyMeilex/rfd) | MIT | yes |
| rgb 0.8.53 | `struct RGB/RGBA/etc.` for sharing pixels between crates + convenience methods for color… | [kornelski](https://github.com/kornelski/rust-rgb) | MIT |  |
| rustc-hash 1.1.0 | speed, non-cryptographic hash used in rustc | [rust-lang-nursery](https://github.com/rust-lang-nursery/rustc-hash) | Apache-2.0 or MIT |  |
| rustc-hash 2.1.5 | A speedy, non-cryptographic hashing algorithm used by rustc | [rust-lang](https://github.com/rust-lang/rustc-hash) | Apache-2.0 OR MIT |  |
| rustversion 1.0.23 | Conditional compilation according to rustc compiler version | [dtolnay](https://github.com/dtolnay/rustversion) | MIT OR Apache-2.0 | yes |
| schannel 0.1.31 | Schannel bindings for rust, allowing SSL/TLS (e.g. https) without openssl | [steffengy](https://github.com/steffengy/schannel-rs) | MIT |  |
| scopeguard 1.2.0 | A RAII scope guard that will run a given closure when it goes out of scope, even if the code… | [bluss](https://github.com/bluss/scopeguard) | MIT OR Apache-2.0 |  |
| serde_repr 0.1.21 | Derive Serialize and Deserialize that delegates to the underlying repr of a C-like enum. | [dtolnay](https://github.com/dtolnay/serde-repr) | MIT OR Apache-2.0 | yes |
| sha1 0.10.7 | SHA-1 hash function | [RustCrypto](https://github.com/RustCrypto/hashes) | MIT OR Apache-2.0 |  |
| sharded-slab 0.1.7 | A lock-free concurrent slab. | [hawkw](https://github.com/hawkw/sharded-slab) | MIT |  |
| simd_helpers 0.1.1 | Helpers to write more compact simd code | [lu-zero](https://github.com/lu-zero/simd_helpers) | MIT | yes |
| sledgehammer_bindgen 0.6.0 | Fast batched js bindings | [demonthos](https://github.com/demonthos/sledgehammer_bindgen) | MIT |  |
| sledgehammer_bindgen_macro 0.6.5 | Fast batched js bindings | [demonthos](https://github.com/demonthos/sledgehammer_bindgen) | MIT | yes |
| sledgehammer_utils 0.3.1 | Utilities for sledgehammer-bindgen | [demonthos](https://github.com/demonthos/sledgehammer_utils) | MIT |  |
| slotmap 1.1.1 | Slotmap data structure | [orlp](https://github.com/orlp/slotmap) | Zlib | yes |
| stable_deref_trait 1.2.1 | An unsafe marker trait for types like Box and Rc that dereference to a stable address even when… | [storyyeller](https://github.com/storyyeller/stable_deref_trait) | MIT OR Apache-2.0 |  |
| subsecond 0.7.10 | A runtime hotpatching engine for Rust hot-reloading. | [DioxusLabs](https://github.com/DioxusLabs/dioxus/tree/main/packages/subsecond) | MIT OR Apache-2.0 |  |
| subsecond-types 0.7.10 | Types crate for the Subsecond hotpatch engine. | [DioxusLabs](https://github.com/DioxusLabs/dioxus/tree/main/packages/subsecond) | MIT OR Apache-2.0 |  |
| subtle 2.6.1 | Pure-Rust traits and utilities for constant-time cryptographic implementations. | [dalek-cryptography](https://github.com/dalek-cryptography/subtle) | BSD-3-Clause |  |
| syn 2.0.119 | Parser for Rust source code | [dtolnay](https://github.com/dtolnay/syn) | MIT OR Apache-2.0 |  |
| synstructure 0.14.0 | Helper methods and macros for custom derives | [mystor](https://github.com/mystor/synstructure) | MIT |  |
| tao 0.34.8 | Cross-platform window manager library. | [tauri-apps](https://github.com/tauri-apps/tao) | Apache-2.0 |  |
| target-features 0.1.6 | Rust compiler target feature database | [calebzulawski](https://github.com/calebzulawski/target-features) | MIT OR Apache-2.0 | yes |
| thread_local 1.1.10 | Per-object thread-local storage | [Amanieu](https://github.com/Amanieu/thread_local-rs) | MIT OR Apache-2.0 |  |
| tiff 0.11.3 | TIFF decoding and encoding library in pure Rust | [image-rs](https://github.com/image-rs/image-tiff) | MIT |  |
| time 0.3.55 | Date and time library. Fully interoperable with the standard library. Mostly compatible with… | [time-rs](https://github.com/time-rs/time) | MIT OR Apache-2.0 |  |
| time-core 0.1.9 | This crate is an implementation detail and should not be relied upon directly. | [time-rs](https://github.com/time-rs/time) | MIT OR Apache-2.0 |  |
| time-macros 0.2.32 | Procedural macros for the time crate. This crate is an implementation detail and should not be… | [time-rs](https://github.com/time-rs/time) | MIT OR Apache-2.0 | yes |
| tinystr 0.8.5 | A small ASCII-only bounded length string representation. | [unicode-org](https://github.com/unicode-org/icu4x) | Unicode-3.0 |  |
| tracing 0.1.45 | Application-level tracing for Rust. | [tokio-rs](https://github.com/tokio-rs/tracing) | MIT |  |
| tracing-attributes 0.1.32 | Procedural macro attributes for automatically instrumenting functions. | [tokio-rs](https://github.com/tokio-rs/tracing) | MIT | yes |
| tracing-core 0.1.37 | Core primitives for application-level tracing. | [tokio-rs](https://github.com/tokio-rs/tracing) | MIT |  |
| tracing-subscriber 0.3.24 | Utilities for implementing and composing `tracing` subscribers. | [tokio-rs](https://github.com/tokio-rs/tracing) | MIT |  |
| tray-icon 0.21.3 | Create tray icons for desktop applications | [tauri-apps](https://github.com/tauri-apps/tray-icon) | MIT OR Apache-2.0 |  |
| tungstenite 0.28.0 | Lightweight stream-based WebSocket implementation | [snapview](https://github.com/snapview/tungstenite-rs) | MIT OR Apache-2.0 |  |
| unicode-segmentation 1.14.0 | This crate provides Grapheme Cluster, Word and Sentence boundaries according to Unicode Standard… | [unicode-rs](https://github.com/unicode-rs/unicode-segmentation) | MIT OR Apache-2.0 |  |
| unicode-xid 0.2.6 | Determine whether characters have the XID_Start or XID_Continue properties according to Unicode… | [unicode-rs](https://github.com/unicode-rs/unicode-xid) | MIT OR Apache-2.0 |  |
| url 2.5.9 | URL library for Rust, based on the WHATWG URL Standard | [servo](https://github.com/servo/rust-url) | MIT OR Apache-2.0 |  |
| utf-8 0.7.6 | Incremental, zero-copy UTF-8 decoding with error handling | [SimonSapin](https://github.com/SimonSapin/rust-utf8) | MIT OR Apache-2.0 |  |
| utf8_iter 1.1.0 | Iterator by char over potentially-invalid UTF-8 in &[u8] | [hsivonen](https://github.com/hsivonen/utf8_iter) | Apache-2.0 OR MIT |  |
| utf_types 1.0.0 | Types for UTF-8 and UTF-16 code units and code unit sequences | [hsivonen](https://github.com/hsivonen/utf_types) | Apache-2.0 OR MIT |  |
| uuid 1.30.0 | A library to generate and parse UUIDs. | [uuid-rs](https://github.com/uuid-rs/uuid) | Apache-2.0 OR MIT |  |
| v_frame 0.3.9 | Video Frame data structures, originally part of rav1e | [rust-av](https://github.com/rust-av/v_frame) | BSD-2-Clause |  |
| version_check 0.9.5 | Tiny crate to check the version of the installed/running rustc. | [SergioBenitez](https://github.com/SergioBenitez/version_check) | MIT or Apache-2.0 |  |
| warnings 0.2.1 | A crate for defining debug only runtime warnings with a way to opt-out | [dioxuslabs](https://github.com/dioxuslabs/warnings) | MIT OR Apache-2.0 |  |
| warnings-macro 0.2.0 | A macro for defining warnings | [dioxuslabs](https://github.com/dioxuslabs/warnings) | MIT OR Apache-2.0 | yes |
| webbrowser 1.2.9 | Open URLs in web browsers available on a platform | [amodm](https://github.com/amodm/webbrowser-rs) | MIT OR Apache-2.0 |  |
| webview2-com 0.38.2 | Rust bindings for the WebView2 COM APIs | [wravery](https://github.com/wravery/webview2-rs) | MIT |  |
| webview2-com-macros 0.8.1 | Macros which generate callback implementations for WebView2 COM APIs | [wravery](https://github.com/wravery/webview2-rs) | MIT | yes |
| webview2-com-sys 0.38.2 | Bindings generated with the windows crate for the WebView2 COM APIs | [wravery](https://github.com/wravery/webview2-rs) | MIT | yes |
| weezl 0.1.12 | Fast LZW compression and decompression. | [image-rs](https://github.com/image-rs/weezl) | MIT OR Apache-2.0 |  |
| windows-collections 0.2.0 | Windows collection types | [microsoft](https://github.com/microsoft/windows-rs) | MIT OR Apache-2.0 |  |
| windows-future 0.2.1 | Windows async types | [microsoft](https://github.com/microsoft/windows-rs) | MIT OR Apache-2.0 |  |
| windows-implement 0.60.2 | The implement macro for the Windows crates | [microsoft](https://github.com/microsoft/windows-rs) | MIT OR Apache-2.0 | yes |
| windows-interface 0.59.3 | The interface macro for the Windows crates | [microsoft](https://github.com/microsoft/windows-rs) | MIT OR Apache-2.0 | yes |
| windows-link 0.1.3 | Linking for Windows | [microsoft](https://github.com/microsoft/windows-rs) | MIT OR Apache-2.0 |  |
| windows-numerics 0.2.0 | Windows numeric types | [microsoft](https://github.com/microsoft/windows-rs) | MIT OR Apache-2.0 |  |
| windows-result 0.3.4 | Windows error handling | [microsoft](https://github.com/microsoft/windows-rs) | MIT OR Apache-2.0 |  |
| windows-strings 0.4.2 | Windows string types | [microsoft](https://github.com/microsoft/windows-rs) | MIT OR Apache-2.0 |  |
| windows-sys 0.59.0 | Rust for Windows | [microsoft](https://github.com/microsoft/windows-rs) | MIT OR Apache-2.0 |  |
| windows-sys 0.60.2 | Rust for Windows | [microsoft](https://github.com/microsoft/windows-rs) | MIT OR Apache-2.0 |  |
| windows-targets 0.52.6 | Import libs for Windows | [microsoft](https://github.com/microsoft/windows-rs) | MIT OR Apache-2.0 |  |
| windows-targets 0.53.5 | Import libs for Windows | [microsoft](https://github.com/microsoft/windows-rs) | MIT OR Apache-2.0 |  |
| windows-threading 0.1.0 | Windows threading | [microsoft](https://github.com/microsoft/windows-rs) | MIT OR Apache-2.0 |  |
| windows-version 0.1.7 | Windows version information | [microsoft](https://github.com/microsoft/windows-rs) | MIT OR Apache-2.0 |  |
| windows_x86_64_msvc 0.52.6 | Import lib for Windows | [microsoft](https://github.com/microsoft/windows-rs) | MIT OR Apache-2.0 | yes |
| windows_x86_64_msvc 0.53.1 | Import lib for Windows | [microsoft](https://github.com/microsoft/windows-rs) | MIT OR Apache-2.0 | yes |
| winnow 0.7.15 | A byte-oriented, zero-copy, parser combinators library | [winnow-rs](https://github.com/winnow-rs/winnow) | MIT |  |
| writeable 0.6.4 | A more efficient alternative to fmt::Display | [unicode-org](https://github.com/unicode-org/icu4x) | Unicode-3.0 |  |
| wry 0.53.5 | Cross-platform WebView rendering library | [tauri-apps](https://github.com/tauri-apps/wry) | Apache-2.0 OR MIT | yes |
| y4m 0.8.0 | YUV4MPEG2 (.y4m) Encoder/Decoder. | [image-rs](https://github.com/image-rs/y4m.git) | MIT |  |
| yoke 0.8.4 | Abstraction allowing borrowed data to be carried along with the backing data it borrows from | [unicode-org](https://github.com/unicode-org/icu4x) | Unicode-3.0 |  |
| yoke-derive 0.8.4 | Custom derive for the yoke crate | [unicode-org](https://github.com/unicode-org/icu4x) | Unicode-3.0 | yes |
| zerocopy 0.8.66 | Zerocopy makes zero-cost memory manipulation effortless. We write "unsafe" so you don't have to. | [google](https://github.com/google/zerocopy) | BSD-2-Clause OR Apache-2.0 OR MIT | yes |
| zerocopy-derive 0.8.66 | Custom derive for traits from the zerocopy crate | [google](https://github.com/google/zerocopy) | BSD-2-Clause OR Apache-2.0 OR MIT | yes |
| zerofrom 0.1.8 | ZeroFrom trait for constructing | [unicode-org](https://github.com/unicode-org/icu4x) | Unicode-3.0 |  |
| zerofrom-derive 0.1.8 | Custom derive for the zerofrom crate | [unicode-org](https://github.com/unicode-org/icu4x) | Unicode-3.0 | yes |
| zerotrie 0.2.5 | A data structure that efficiently maps strings to integers | [unicode-org](https://github.com/unicode-org/icu4x) | Unicode-3.0 |  |
| zerovec 0.11.9 | Zero-copy vector backed by a byte array | [unicode-org](https://github.com/unicode-org/icu4x) | Unicode-3.0 |  |
| zerovec-derive 0.11.7 | Custom derive for the zerovec crate | [unicode-org](https://github.com/unicode-org/icu4x) | Unicode-3.0 | yes |
| zune-core 0.5.6 | Core utilities for image processing in the zune family of crates | [etemesi254](https://github.com/etemesi254/zune-image) | MIT OR Apache-2.0 OR Zlib |  |
| zune-inflate 0.2.56 | A heavily optimized deflate, zlib and gzip decompressor in safe Rust, with whole buffer and… | [etemesi254](https://github.com/etemesi254/zune-image/tree/dev/crates/zune-inflate) | MIT OR Apache-2.0 OR Zlib |  |
| zune-jpeg 0.5.19 | A fast, correct and safe jpeg decoder | [etemesi254](https://github.com/etemesi254/zune-image/tree/dev/crates/zune-jpeg) | MIT OR Apache-2.0 OR Zlib |  |
