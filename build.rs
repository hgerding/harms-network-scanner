//! Gives the finished program its logo on Windows. Runs no other program and reads nothing from the
//! network.

fn main() {
    println!("cargo::rerun-if-changed=logo/logo.ico");
    println!("cargo::rerun-if-changed=build.rs");
    if std::env::var("CARGO_CFG_TARGET_ENV").is_ok_and(|env| env == "msvc") {
        let file = std::path::Path::new(&std::env::var("OUT_DIR").expect("cargo sets this")).join("logo.res");
        std::fs::write(&file, logo()).expect("cargo's own folder can be written");
        println!("cargo::rustc-link-arg-bins={}", file.display());
        // Windows looks for its own libraries beside a program first. This makes it look only in its system
        // folder, so that a file somebody put in the downloads folder is never loaded.
        println!("cargo::rustc-link-arg-bins=/DEPENDENTLOADFLAG:0x800");
    }
}

/// Turns the logo into the form in which Microsoft's linker takes it, so that Windows shows it for the
/// program file. An .ico file is a list of pictures; in a program each picture is a part of its own, and
/// a "group" with the number 1 lists them.
fn logo() -> Vec<u8> {
    const PICTURE: u16 = 3;
    const GROUP: u16 = 14;
    let icon = std::fs::read("logo/logo.ico").expect("logo/logo.ico belongs to this project");
    let count = u16::from_le_bytes([icon[4], icon[5]]) as usize;
    let mut group = icon[..6].to_vec();
    let mut file = Vec::new();
    add(&mut file, 0, 0, &[]);
    for (entry, number) in icon[6..6 + 16 * count].chunks(16).zip(1u16..) {
        let at = |i: usize| u32::from_le_bytes(entry[i..i + 4].try_into().expect("four bytes")) as usize;
        let (length, start) = (at(8), at(12));
        add(&mut file, PICTURE, number, &icon[start..start + length]);
        group.extend(&entry[..12]);
        group.extend(number.to_le_bytes());
    }
    add(&mut file, GROUP, 1, &group);
    file
}

/// Adds one part in the .res format: lengths, kind, number, flags and the data, filled up to four bytes.
fn add(file: &mut Vec<u8>, kind: u16, number: u16, data: &[u8]) {
    const HEADER: u32 = 32;
    file.extend((data.len() as u32).to_le_bytes());
    file.extend(HEADER.to_le_bytes());
    for half in [0xFFFF, kind, 0xFFFF, number] {
        file.extend(half.to_le_bytes());
    }
    file.extend([0; 16]);
    file.extend(data);
    file.resize(file.len().next_multiple_of(4), 0);
}
