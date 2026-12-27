//! Everything that asks the operating system directly. All `unsafe` code of the library is here
//! and in `db.rs`; each block says why it is sound.

#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub use windows::*;

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
pub use linux::*;

#[cfg(not(any(windows, target_os = "linux")))]
compile_error!("this program runs on Windows, and on Linux without a window");
