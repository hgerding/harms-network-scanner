//! Who made a network adapter, read from the first half of its MAC address.
//!
//! IEEE hands out those first halves and publishes who got them. The program brings a copy, and a
//! newer one may lie beside the saved scans. Looking up an address never sends it anywhere.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use crate::{Error, Result, invalid};

const BUILT_IN: &str = include_str!("../data/makers.txt");
const FILE: &str = "makers.txt";
/// The registries for large, medium and small blocks, and an older one for small blocks.
pub const SOURCES: [&str; 4] = [
    "https://standards-oui.ieee.org/oui/oui.csv",
    "https://standards-oui.ieee.org/oui28/mam.csv",
    "https://standards-oui.ieee.org/oui36/oui36.csv",
    "https://standards-oui.ieee.org/iab/iab.csv",
];
/// A list with fewer blocks than this is cut off or something else altogether.
const FEWEST: usize = 40_000;
/// IEEE itself appears as the owner of blocks that it shares out in smaller parts.
const SHARED: &str = "IEEE Registration Authority";

pub struct Makers {
    /// When IEEE's list was fetched, such as 2026-12-25.
    pub date: String,
    /// From the first 6, 7 or 9 digits of an address to the maker.
    blocks: BTreeMap<String, String>,
}

impl Makers {
    /// The newer list if the person fetched one, otherwise the one that came with the program.
    pub fn load(folder: &Path) -> Self {
        let built_in = || Self::read(BUILT_IN).expect("the list in the program is checked by a test");
        let own = std::fs::read_to_string(folder.join(FILE)).ok().and_then(|text| Self::read(&text).ok());
        match own {
            Some(own) if own.date.as_str() >= BUILT_IN.lines().next().unwrap_or_default() => own,
            _ => built_in(),
        }
    }

    pub fn count(&self) -> usize {
        self.blocks.len()
    }

    /// The file has the date on the first line, then each maker with its blocks.
    fn read(text: &str) -> Result<Self> {
        let mut lines = text.lines();
        let date = lines.next().unwrap_or_default().to_string();
        let mut blocks = BTreeMap::new();
        for line in lines {
            let (maker, list) = line.split_once('\t').ok_or_else(|| invalid("the list of makers is damaged"))?;
            blocks.extend(list.split(' ').map(|block| (block.to_string(), maker.to_string())));
        }
        Self { date, blocks }.checked()
    }

    fn checked(self) -> Result<Self> {
        let date = self.date.len() == 10 && self.date.chars().all(|c| c.is_ascii_digit() || c == '-');
        let blocks = self.blocks.keys().all(|b| matches!(b.len(), 6 | 7 | 9) && b.chars().all(is_digit));
        if !date || !blocks || self.count() < FEWEST {
            return Err(invalid("this is not a complete list of makers, so the old one stays in use"));
        }
        Ok(self)
    }

    fn write(&self) -> String {
        let mut makers: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
        for (block, maker) in &self.blocks {
            makers.entry(maker).or_default().push(block);
        }
        let lines = makers.iter().map(|(maker, blocks)| format!("{maker}\t{}\n", blocks.join(" ")));
        format!("{}\n{}", self.date, lines.collect::<String>())
    }

    /// The maker, or why there is none to name.
    pub fn of(&self, mac: &str) -> &str {
        let digits: String = mac.chars().filter(|c| c.is_ascii_hexdigit()).collect::<String>().to_uppercase();
        if digits.len() != 12 {
            return "not a MAC address";
        }
        // This bit says that software made the address up. Phones do so to avoid being followed.
        if u8::from_str_radix(&digits[..2], 16).is_ok_and(|first| first & 2 != 0) {
            return "random or virtual address";
        }
        match [9, 7, 6].iter().find_map(|length| self.blocks.get(&digits[..*length])).map(String::as_str) {
            Some(SHARED) | None => "unknown maker",
            Some(maker) => maker,
        }
    }

    /// Fetches the newest list from these addresses and keeps it in the folder.
    pub fn update(folder: &Path, today: &str, from: &[String]) -> Result<Self> {
        let mut blocks = BTreeMap::new();
        for address in from {
            read_csv(&download(address)?, &mut blocks).map_err(|_| {
                invalid(format!("{address} is not a list like those from IEEE, so the old one stays in use"))
            })?;
        }
        Self { date: today.to_string(), blocks }.keep(folder)
    }

    /// Reads files that the person downloaded from IEEE. What they do not mention stays as it is.
    pub fn import(folder: &Path, today: &str, files: &[PathBuf]) -> Result<Self> {
        let mut blocks = Self::load(folder).blocks;
        for file in files {
            read_csv(&String::from_utf8_lossy(&std::fs::read(file)?), &mut blocks)?;
        }
        Self { date: today.to_string(), blocks }.keep(folder)
    }

    /// Only a complete list replaces the old one, and it does so in one step.
    fn keep(self, folder: &Path) -> Result<Self> {
        let new = self.checked()?;
        std::fs::create_dir_all(folder)?;
        let draft = folder.join(format!("{FILE}.{}.tmp", std::process::id()));
        std::fs::write(&draft, new.write())?;
        std::fs::rename(&draft, folder.join(FILE))?;
        Ok(new)
    }
}

/// Where to fetch the list: what the person typed, with spaces or line ends between the addresses, or
/// IEEE's own addresses when nothing is typed.
pub fn addresses(typed: &str) -> Result<Vec<String>> {
    let found: Vec<String> = typed.split_whitespace().map(String::from).collect();
    if let Some(wrong) = found.iter().find(|a| a.strip_prefix("https://").is_none_or(|rest| !rest.contains('.'))) {
        return Err(invalid(format!("\"{wrong}\" is not an address that begins with https://")));
    }
    Ok(if found.is_empty() { SOURCES.map(String::from).to_vec() } else { found })
}

fn is_digit(c: char) -> bool {
    c.is_ascii_digit() || ('A'..='F').contains(&c)
}

/// IEEE's columns are registry, block, maker and postal address. A quoted cell may hold commas,
/// line ends and doubled quotes.
fn read_csv(text: &str, blocks: &mut BTreeMap<String, String>) -> Result<()> {
    let mut rows: Vec<Vec<String>> = vec![vec![String::new()]];
    let mut quoted = false;
    let mut letters = text.trim_start_matches('\u{feff}').chars().peekable();
    while let Some(letter) = letters.next() {
        let row = rows.last_mut().expect("starts with one row");
        let cell = row.last_mut().expect("every row starts with one cell");
        match letter {
            '"' if quoted && letters.peek() == Some(&'"') => {
                letters.next();
                cell.push('"');
            }
            '"' => quoted = !quoted,
            ',' if !quoted => row.push(String::new()),
            '\n' if !quoted => rows.push(vec![String::new()]),
            other => cell.push(other),
        }
    }
    let known = rows.first().is_some_and(|row| row.len() >= 3 && row[1].trim() == "Assignment");
    if !known || quoted {
        return Err(invalid("this is not a complete CSV file from IEEE, so the old list stays in use"));
    }
    for row in rows.iter().skip(1).filter(|row| row.len() >= 3) {
        let maker: Vec<&str> = row[2].split(|c: char| c.is_whitespace() || c.is_control()).collect();
        let maker = maker.into_iter().filter(|word| !word.is_empty()).collect::<Vec<_>>().join(" ");
        let maker = if maker.is_empty() { "Private".to_string() } else { maker };
        blocks.insert(row[1].trim().to_uppercase(), maker);
    }
    Ok(())
}

/// Lets the system's own curl do it: Windows brings and updates one, so this program needs no code
/// for encrypted connections.
fn download(address: &str) -> Result<String> {
    let mut curl = Command::new(curl_program());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        curl.creation_flags(CREATE_NO_WINDOW);
    }
    let options = ["--disable", "--globoff", "--fail", "--silent", "--show-error", "--max-time", "120"];
    // Follows an address that has moved, but never to an unencrypted one.
    let moved = ["--proto", "=https", "--proto-redir", "=https", "--location", "--max-redirs", "5"];
    let output = curl
        .args(options)
        .args(moved)
        .args(["--max-filesize", "30000000", address])
        .stdin(Stdio::null())
        .output()
        .map_err(|e| Error::Invalid(format!("could not start curl: {e}")))?;
    if !output.status.success() {
        let reason = String::from_utf8_lossy(&output.stderr);
        return Err(Error::Invalid(format!("could not fetch {address}: {}", reason.trim())));
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

#[cfg(windows)]
fn curl_program() -> PathBuf {
    // The full path, so that no other curl.exe can take its place.
    let system = std::env::var_os("SystemRoot").map_or_else(|| PathBuf::from("C:\\Windows"), PathBuf::from);
    system.join("System32").join("curl.exe")
}

#[cfg(not(windows))]
fn curl_program() -> PathBuf {
    PathBuf::from("curl")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_the_maker_or_says_why_not() {
        let makers = Makers::read(BUILT_IN).unwrap();
        assert_eq!(makers.of("b8:27:eb:12:34:56"), "Raspberry Pi Foundation");
        assert_eq!(makers.of("B8-27-EB-12-34-56"), "Raspberry Pi Foundation");
        // The longest block wins: this one is a small part of a shared block.
        assert_eq!(makers.of("c8:5c:e2:7a:bc:de"), "SYNERGY SYSTEMS AND SOLUTIONS");
        assert!(makers.of("5e:38:8c:fa:d6:6c").starts_with("random"));
        assert_eq!(makers.of("00:50:c2:ff:ff:ff"), "unknown maker");
        assert_eq!(makers.of("12"), "not a MAC address");
        assert_eq!(Makers::read(&makers.write()).unwrap().blocks, makers.blocks);
    }

    #[test]
    fn addresses_are_the_ones_of_ieee_until_somebody_types_others() {
        assert_eq!(addresses(" \n").unwrap(), SOURCES);
        let own = "https://example.org/a.csv\n  https://example.org/b.csv?x=[1]\n";
        assert_eq!(addresses(own).unwrap(), ["https://example.org/a.csv", "https://example.org/b.csv?x=[1]"]);
        for wrong in ["http://example.org/a.csv", "--output", "https://", "https://example.org file"] {
            assert!(addresses(wrong).is_err(), "{wrong}");
        }
    }

    #[test]
    fn a_file_from_ieee_is_added_and_a_wrong_one_changes_nothing() {
        let folder = std::env::temp_dir().join(format!("harms-makers-{}", std::process::id()));
        std::fs::create_dir_all(&folder).unwrap();
        let file = folder.join("oui.csv");
        let csv = "Registry,Assignment,Organization Name,Organization Address\r\n\
                   MA-L,B827EB,\"Pi, \"\"New\"\"  Name\",\"Line 1\nLine 2\"\r\nMA-L,00AABB,,\r\n";
        std::fs::write(&file, csv).unwrap();
        let files = [file.clone()];
        let new = Makers::import(&folder, "2999-01-01", &files).unwrap();
        assert_eq!((new.of("b8:27:eb:0:0:1"), new.of("b8:27:eb:00:00:01")), ("not a MAC address", "Pi, \"New\" Name"));
        assert_eq!(new.of("00:aa:bb:00:00:01"), "Private");
        assert_eq!(Makers::load(&folder).date, "2999-01-01");
        for wrong in
            ["<html>sorry</html>", "Registry,Assignment,Organization Name\nMA-L,\"cut", "a,Assignment,c\nx,zz,y\n"]
        {
            std::fs::write(&file, wrong).unwrap();
            assert!(Makers::import(&folder, "2999-01-02", &files).is_err(), "{wrong}");
        }
        assert_eq!(Makers::load(&folder).date, "2999-01-01");
        std::fs::write(folder.join(FILE), "damaged").unwrap();
        assert_ne!(Makers::load(&folder).date, "2999-01-01");
        std::fs::remove_dir_all(&folder).unwrap();
    }
}
