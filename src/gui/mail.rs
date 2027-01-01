//! A new email with a file in it. A link for an email cannot bring a file along, so the email programs that
//! can take one are started in their own way. Nothing is sent: a person fills in the address and sends it.
//!
//! - eM Client and Outlook open an email file (.eml) with "X-Unsent: 1" in it as an email to write.
//! - Thunderbird takes everything on its command line.
//!
//! The new Outlook has neither. For that one and for any other program the link stays, without the file.

use std::io::{Error, Result, Write};
use std::path::{Path, PathBuf};
use std::process::Command;

use super::device::open_mail;

/// Some email programs leave out everything when a link is long.
const MOST_IN_LINK: usize = 1500;

pub struct Letter {
    pub subject: String,
    pub text: String,
    /// Goes along where there is room. It is in the file with the scans too.
    pub note: String,
    pub file: PathBuf,
}

#[derive(Debug, PartialEq)]
#[cfg_attr(not(windows), allow(dead_code))]
enum Program {
    EmClient(PathBuf),
    Outlook(PathBuf),
    Thunderbird(PathBuf),
}

/// Opens it in the email program of this computer, and says whether the file is in it. An email file is put in
/// `folder`, because the program reads it later.
pub fn open(letter: &Letter, folder: &Path) -> Result<bool> {
    let started = program().map(|program| start(&program, letter, folder));
    // Without the file is better than no email.
    if let Some(Ok(())) = started { Ok(true) } else { open_mail(&link(letter)).map(|()| false) }
}

fn start(program: &Program, letter: &Letter, folder: &Path) -> Result<()> {
    let (path, arguments) = match program {
        Program::EmClient(path) => (path, ["/open".into(), email_file(letter, folder)?.into_os_string()]),
        Program::Outlook(path) => (path, ["/eml".into(), email_file(letter, folder)?.into_os_string()]),
        Program::Thunderbird(path) => (path, ["-compose".into(), for_thunderbird(letter)?.into()]),
    };
    Command::new(path).args(arguments).spawn().map(drop)
}

/// Those of earlier emails, which have scans in them. One that is still open stays until the next time.
pub fn tidy(folder: &Path) {
    for file in std::fs::read_dir(folder).into_iter().flatten().flatten() {
        if file.path().extension().is_some_and(|end| end == "eml") {
            let _ = std::fs::remove_file(file.path());
        }
    }
}

fn email_file(letter: &Letter, folder: &Path) -> Result<PathBuf> {
    std::fs::create_dir_all(folder)?;
    tidy(folder);
    let content = email(letter, &std::fs::read(&letter.file)?);
    for number in 1..100 {
        let path = std::path::absolute(folder.join(format!("email-{number}.eml")))?;
        match std::fs::File::create_new(&path) {
            Ok(mut file) => return file.write_all(content.as_bytes()).map(|()| path),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error),
        }
    }
    Err(Error::other("too many emails are still open"))
}

/// An email as it is written down everywhere (RFC 5322 and RFC 2045), in plain ASCII.
fn email(letter: &Letter, file: &[u8]) -> String {
    const BORDER: &str = "----=_harms-network-scanner";
    let name = name_of(&letter.file);
    let text = base64(letter.whole().replace('\n', "\r\n").as_bytes());
    [
        "X-Unsent: 1",
        &format!("Subject: {}", header(&letter.subject)),
        "MIME-Version: 1.0",
        &format!("Content-Type: multipart/mixed; boundary=\"{BORDER}\""),
        "",
        &format!("--{BORDER}"),
        "Content-Type: text/plain; charset=utf-8",
        "Content-Transfer-Encoding: base64",
        "",
        &text,
        &format!("--{BORDER}"),
        &format!("Content-Type: application/zip; name=\"{name}\""),
        "Content-Transfer-Encoding: base64",
        &format!("Content-Disposition: attachment; filename=\"{name}\""),
        "",
        &base64(file),
        &format!("--{BORDER}--"),
        "",
    ]
    .join("\r\n")
}

/// Other letters than ASCII are only allowed in short coded pieces (RFC 2047), which also keep a line break out.
fn header(text: &str) -> String {
    let mut pieces = vec![String::new()];
    for letter in text.chars() {
        if pieces.last().is_some_and(|piece| piece.len() + letter.len_utf8() > 42) {
            pieces.push(String::new());
        }
        pieces.last_mut().expect("there is always one").push(letter);
    }
    let coded: Vec<_> = pieces.iter().map(|piece| format!("=?utf-8?B?{}?=", base64(piece.as_bytes()))).collect();
    coded.join("\r\n ")
}

/// In lines of 76, as an email wants them.
fn base64(bytes: &[u8]) -> String {
    const LETTERS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut text = String::with_capacity(bytes.len() / 57 * 78 + 80);
    for (number, line) in bytes.chunks(57).enumerate() {
        if number > 0 {
            text.push_str("\r\n");
        }
        for three in line.chunks(3) {
            let byte = |at: usize| u32::from(three.get(at).copied().unwrap_or(0));
            let bits = byte(0) << 16 | byte(1) << 8 | byte(2);
            for at in 0..4 {
                let letter = LETTERS[(bits >> (18 - 6 * at) & 63) as usize];
                text.push(if at > three.len() { '=' } else { char::from(letter) });
            }
        }
    }
    text
}

/// Thunderbird splits this at commas and decodes each part once. The file is a web address, which is coded already.
/// The text is that of a web page (format 1), so what means something there is written differently.
fn for_thunderbird(letter: &Letter) -> Result<String> {
    let file = std::path::absolute(&letter.file)?;
    let file = file.to_str().ok_or_else(|| Error::other("this folder has an odd name"))?.replace('\\', "/");
    let file: Vec<_> = file.split('/').map(coded).collect();
    let file = file.join("/").replacen("%3A", ":", 1);
    let text = letter.whole().replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;");
    Ok(format!(
        "format=1,subject={},body={},attachment={}",
        coded(&letter.subject),
        coded(&text),
        // A folder in the network starts with two slashes, and then its computer is already there.
        coded(&if file.starts_with("//") {
            format!("file:{file}")
        } else {
            format!("file:///{}", file.trim_start_matches('/'))
        })
    ))
}

impl Letter {
    fn whole(&self) -> String {
        let note = self.note.trim();
        if note.is_empty() { self.text.clone() } else { format!("{}\n\n{note}", self.text) }.replace("\r\n", "\n")
    }
}

fn link(letter: &Letter) -> String {
    let with = |text: &str| format!("mailto:?subject={}&body={}", coded(&letter.subject), coded(text));
    let whole = with(&letter.whole());
    if whole.len() > MOST_IN_LINK { with(&letter.text) } else { whole }
}

/// For a link: everything but plain letters and digits as the numbers of its bytes.
fn coded(text: &str) -> String {
    let text = text.replace("\r\n", "\n").replace('\n', "\r\n");
    let plain = |byte: u8| byte.is_ascii_alphanumeric() || b"-._~".contains(&byte);
    text.bytes().map(|b| if plain(b) { char::from(b).to_string() } else { format!("%{b:02X}") }).collect()
}

pub fn name_of(path: &Path) -> String {
    path.file_name().unwrap_or_default().to_string_lossy().into_owned()
}

/// The program that Windows opens links for an email with, which is what people choose in its settings.
#[cfg(windows)]
fn program() -> Option<Program> {
    use windows_sys::Win32::UI::Shell::{
        ASSOCF_NONE, ASSOCSTR, ASSOCSTR_APPID, ASSOCSTR_EXECUTABLE, AssocQueryStringW,
    };
    let ask = |what: ASSOCSTR| {
        let link: Vec<u16> = "mailto\0".encode_utf16().collect();
        let mut answer = [0u16; 1024];
        let mut size = answer.len() as u32;
        // SAFETY: the link ends with a zero, and the size is that of the buffer.
        let done = unsafe {
            AssocQueryStringW(ASSOCF_NONE, what, link.as_ptr(), std::ptr::null(), answer.as_mut_ptr(), &mut size)
        };
        let end = answer.iter().position(|unit| *unit == 0).unwrap_or(0);
        if done == 0 { String::from_utf16_lossy(&answer[..end]) } else { String::new() }
    };
    // From version 11 on, eM Client is an app, which starts by this name. It is a special link that leads nowhere
    // when it is followed.
    let app =
        std::env::var_os("LOCALAPPDATA").map(|folder| Path::new(&folder).join("Microsoft\\WindowsApps\\emclient.exe"));
    let app = app.filter(|app| app.symlink_metadata().is_ok());
    recognise(&ask(ASSOCSTR_EXECUTABLE), &ask(ASSOCSTR_APPID), app)
}

#[cfg(target_os = "macos")]
fn program() -> Option<Program> {
    None
}

#[cfg(not(any(windows, target_os = "macos")))]
fn program() -> Option<Program> {
    let asked = Command::new("xdg-mime").args(["query", "default", "x-scheme-handler/mailto"]).output().ok()?;
    let name = String::from_utf8_lossy(&asked.stdout).to_lowercase();
    name.contains("thunderbird").then(|| Program::Thunderbird("thunderbird".into()))
}

/// `path` is the program behind the link, `id` its name when it is an app, and `em_client` where that app starts.
#[cfg_attr(not(windows), allow(dead_code))]
fn recognise(path: &str, id: &str, em_client: Option<PathBuf>) -> Option<Program> {
    let name = path.rsplit(['\\', '/']).next().unwrap_or_default().to_lowercase();
    match name.as_str() {
        "mailclient.exe" | "emclient.exe" => Some(Program::EmClient(em_client.unwrap_or_else(|| path.into()))),
        "outlook.exe" => Some(Program::Outlook(path.into())),
        "thunderbird.exe" => Some(Program::Thunderbird(path.into())),
        _ if id.to_lowercase().starts_with("emclient.") => em_client.map(Program::EmClient),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn letter(subject: &str, text: &str, note: &str) -> Letter {
        Letter { subject: subject.into(), text: text.into(), note: note.into(), file: "scans (2).zip".into() }
    }

    #[test]
    fn the_email_cannot_be_changed_by_what_is_in_it() {
        let evil = letter("A & b", "ü", "slow\n&bcc=x@example.com \"?#%");
        assert_eq!(
            link(&evil),
            "mailto:?subject=A%20%26%20b&body=%C3%BC%0D%0A%0D%0Aslow%0D%0A%26bcc%3Dx%40example.com%20%22%3F%23%25"
        );
        assert_eq!(link(&letter("a", "b", &"x".repeat(MOST_IN_LINK))), "mailto:?subject=a&body=b");
        assert_eq!(link(&letter("a", "b", " \n")), "mailto:?subject=a&body=b");

        let evil = letter("A\r\nBcc: x@example.com", "b', to='x", "\n\n------=_harms-network-scanner\nBcc: y");
        let file = email(&evil, b"PK");
        assert!(file.is_ascii() && !file.contains("Bcc") && file.matches("--=_harms").count() == 4);
        let arguments = for_thunderbird(&evil).unwrap();
        assert!(arguments.matches(',').count() == 3 && !arguments.contains(['\'', '"', ' ']));
        assert!(for_thunderbird(&letter("", "<b>&", "")).unwrap().contains("body=%26lt%3Bb%26gt%3B%26amp%3B,"));
    }

    #[test]
    fn an_email_file_is_as_the_rules_say() {
        for (bytes, text) in [("", ""), ("f", "Zg=="), ("fo", "Zm8="), ("foo", "Zm9v"), ("foob", "Zm9vYg==")] {
            assert_eq!(base64(bytes.as_bytes()), text);
        }
        assert!(base64(&[255; 1000]).split("\r\n").all(|line| line.len() <= 76));
        let subject = header(&"扫描".repeat(40));
        assert!(subject.split("\r\n ").all(|piece| piece.len() <= 75 && piece.ends_with("?=")), "{subject}");
        let file = email(&letter("Scans", "Hello", "Note"), b"PK");
        assert!(file.starts_with("X-Unsent: 1\r\nSubject: =?utf-8?B?U2NhbnM=?=\r\n"));
        assert!(file.contains("filename=\"scans (2).zip\"\r\n\r\nUEs=\r\n--"));
        assert!(file.contains(&base64(b"Hello\r\n\r\nNote")));
    }

    #[test]
    fn email_files_are_made_and_cleared_away() {
        let folder = std::env::temp_dir().join(format!("hns-mail-{}", std::process::id()));
        std::fs::create_dir_all(&folder).unwrap();
        let mut letter = letter("a", "b", "");
        letter.file = folder.join("scans.zip");
        std::fs::write(&letter.file, "PK").unwrap();
        let made = email_file(&letter, &folder).unwrap();
        assert!(made.is_absolute() && std::fs::read_to_string(&made).unwrap().contains("UEs="));
        assert_eq!(email_file(&letter, &folder).unwrap(), made);
        tidy(&folder);
        assert!(!made.exists() && letter.file.exists());
        std::fs::remove_dir_all(folder).unwrap();
    }

    #[test]
    fn the_email_program_is_recognised() {
        let app = || Some(PathBuf::from("app"));
        let old = r"C:\Program Files (x86)\eM Client\MailClient.exe";
        assert_eq!(recognise(old, "", None), Some(Program::EmClient(old.into())));
        assert_eq!(recognise(old, "", app()), Some(Program::EmClient("app".into())));
        assert_eq!(
            recognise("", "eMClient.20054CA46072C_veq4nz3ze5v72!App", app()),
            Some(Program::EmClient("app".into()))
        );
        let outlook = r"C:\Program Files\Microsoft Office\Root\Office16\OUTLOOK.EXE";
        assert_eq!(recognise(outlook, "", app()), Some(Program::Outlook(outlook.into())));
        let bird = r"C:\Program Files\Mozilla Thunderbird\thunderbird.exe";
        assert_eq!(recognise(bird, "", None), Some(Program::Thunderbird(bird.into())));
        for (path, id) in
            [("", ""), (r"C:\x\olk.exe", "Microsoft.OutlookForWindows_8wekyb3d8bbwe!x"), ("chrome.exe", "")]
        {
            assert_eq!(recognise(path, id, app()), None);
        }
    }
}
