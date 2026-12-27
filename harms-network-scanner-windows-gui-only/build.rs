//! Tells Microsoft's linker two things about the finished program. Runs no other program and reads
//! nothing from the network.

fn main() {
    println!("cargo::rerun-if-changed=app.manifest");
    println!("cargo::rerun-if-changed=build.rs");
    let msvc = std::env::var("CARGO_CFG_TARGET_ENV").is_ok_and(|env| env == "msvc");
    if msvc {
        let folder = std::env::var("CARGO_MANIFEST_DIR").expect("cargo sets this");
        println!("cargo::rustc-link-arg-bins=/MANIFEST:EMBED");
        println!("cargo::rustc-link-arg-bins=/MANIFESTINPUT:{folder}\\app.manifest");
        // Load Windows libraries from the system folder only, so that a file with the same name placed
        // beside this program is never run.
        println!("cargo::rustc-link-arg-bins=/DEPENDENTLOADFLAG:0x800");
    }
}
