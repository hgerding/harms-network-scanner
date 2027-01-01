//! What to do with a device or a port that the person clicked: a page for the browser, a program that
//! speaks the language of the service, or only an explanation. Nothing here contacts the device.

use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;

use crate::{Proto, Result, invalid, services};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    /// For the person's own browser.
    Page(String),
    /// Always a full path, so that no other program of the same name runs. On Windows no argument has spaces.
    Program { path: PathBuf, arguments: Vec<String> },
    /// A line for the shell in Terminal on a Mac. Nothing that a device said gets in here.
    Script(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Way {
    /// What the port is for and what to know before going there.
    pub text: String,
    /// The words on the button and what it does. `None` when nothing fits.
    pub main: Option<(String, Action)>,
    /// A web address that might work, for a port that nobody knows.
    pub maybe: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Service {
    Web,
    SecureWeb,
    Ssh,
    Telnet,
    Ftp,
    RemoteDesktop,
    Shares,
    Vnc,
    Dns,
    /// Known, but no usual program goes with it.
    Other,
    Unknown,
}

/// Programs people install themselves, and below which folder of installed programs.
const PUTTY: &[&str] = &["PuTTY\\putty.exe"];
const FTP: &[&str] = &["FileZilla FTP Client\\filezilla.exe", "WinSCP\\WinSCP.exe"];
const VNC: &[&str] = &[
    "TightVNC\\tvnviewer.exe",
    "RealVNC\\VNC Viewer\\vncviewer.exe",
    "uvnc bvba\\UltraVNC\\vncviewer.exe",
    "TigerVNC\\vncviewer.exe",
];

/// Programs for a command line, and what comes before the command in each.
const TERMINALS: &[(&str, &str)] = &[
    ("x-terminal-emulator", "-e"),
    ("gnome-terminal", "--"),
    ("ptyxis", "--"),
    ("konsole", "-e"),
    ("xfce4-terminal", "-x"),
    ("mate-terminal", "-x"),
    ("alacritty", "-e"),
    ("kitty", "-e"),
    ("foot", "-e"),
    ("xterm", "-e"),
];

/// What the device said counts more than the number of the port.
fn service(port: u16, banner: &str, known: bool) -> Service {
    match services::spoken(banner) {
        Some("ssh") => return Service::Ssh,
        Some("vnc") => return Service::Vnc,
        Some("ftp") => return Service::Ftp,
        Some("http") if !services::speaks_https(port) => return Service::Web,
        _ => {}
    }
    match services::name(Proto::Tcp, port).unwrap_or_default() {
        "ssh" | "ssh-alt" => Service::Ssh,
        "telnet" => Service::Telnet,
        "ftp" | "ftp-alt" => Service::Ftp,
        "dns" => Service::Dns,
        "rdp" => Service::RemoteDesktop,
        "smb" | "netbios-ssn" => Service::Shares,
        "cpanel-tls" | "webmin" | "synology-https" => Service::SecureWeb,
        "cpanel" | "kibana" | "vnc-http" | "weblogic" | "abyss" | "ipp" => Service::Web,
        _ if (5900..=5903).contains(&port) => Service::Vnc,
        _ if services::speaks_https(port) => Service::SecureWeb,
        _ if services::speaks_http(port) => Service::Web,
        _ if known => Service::Other,
        _ => Service::Unknown,
    }
}

/// `banner` is what the port said in the scan, and `purpose` what it is usually for.
pub fn way_to(ip: IpAddr, port: Option<u16>, banner: &str, purpose: Option<&str>) -> Way {
    Finder { system: OWN, installed: &installed, zone: &zone }.way_to(ip, port, banner, purpose)
}

/// The web address that the person wants for a port, for this device. `{address}` and `{port}` stand for those
/// of the device. Only for the browser: any other kind of address could start a program, and settings can come
/// from somebody else. Nothing that a device said gets in here.
pub fn own_address(typed: &str, ip: IpAddr, port: u16) -> Result<String> {
    const LONGEST: usize = 500;
    let typed = typed.trim();
    let lower = typed.to_ascii_lowercase();
    let Some(rest) = lower.strip_prefix("https://").or_else(|| lower.strip_prefix("http://")) else {
        return Err(invalid("an address of your own has to begin with http:// or https://"));
    };
    if typed.len() > LONGEST || typed.chars().any(|c| c.is_whitespace() || c.is_control() || "\"<>\\^`|".contains(c)) {
        return Err(invalid("this address is too long, or has spaces or signs in it that do not belong there"));
    }
    let host = rest.split(['/', '?', '#']).next().unwrap_or_default();
    if host.is_empty() || host.starts_with(':') {
        return Err(invalid("the name or the address of a device is missing after ://"));
    }
    if host.contains('@') {
        return Err(invalid(
            "a user name or password does not belong in this address, because everybody could read it",
        ));
    }
    if typed.replace("{address}", "").replace("{port}", "").contains(['{', '}']) {
        return Err(invalid("only {address} and {port} can stand in braces"));
    }
    Ok(typed.replace("{address}", &in_address(ip)).replace("{port}", &port.to_string()))
}

/// Whether such an address can lead anywhere for this device. Browsers cannot open fe80 addresses.
pub fn fits(typed: &str, ip: IpAddr) -> bool {
    !(typed.contains("{address}") && matches!(ip, IpAddr::V6(v6) if v6.is_unicast_link_local()))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum System {
    Windows,
    Mac,
    Linux,
    Other,
}

const OWN: System = if cfg!(windows) {
    System::Windows
} else if cfg!(target_os = "macos") {
    System::Mac
} else if cfg!(target_os = "linux") {
    System::Linux
} else {
    System::Other
};

struct Finder<'a> {
    system: System,
    /// The full path of the first of these programs that is there.
    installed: &'a dyn Fn(&[&str]) -> Option<PathBuf>,
    /// The number of the adapter behind which a link-local address was seen.
    zone: &'a dyn Fn(IpAddr) -> Option<u32>,
}

impl Finder<'_> {
    fn way_to(&self, ip: IpAddr, port: Option<u16>, banner: &str, purpose: Option<&str>) -> Way {
        let link_local = matches!(ip, IpAddr::V6(v6) if v6.is_unicast_link_local());
        let Some(port) = port else {
            return match link_local {
                true => Way { text: OTHER_ADDRESS.into(), ..Way::default() },
                false => page(format!("http://{}", in_address(ip)), "Go to this device in your browser?".into()),
            };
        };
        let at = SocketAddr::new(ip, port);
        let service = service(port, banner, purpose.is_some());
        let mut text = purpose.map(|p| format!("{}.", p.trim_end_matches('.'))).unwrap_or_default();
        let mut add = |more: &str| {
            text.push_str(if text.is_empty() { "" } else { "\n\n" });
            text.push_str(more);
        };
        let unprotected = "Passwords are sent unprotected, so others on the network could read them.";
        // Browsers and most programs have no place for the adapter that such an address needs.
        if link_local && !matches!(service, Service::Ssh | Service::Telnet | Service::Shares | Service::Other) {
            add(OTHER_ADDRESS);
            return Way { text, ..Way::default() };
        }
        let zone = if link_local { (self.zone)(ip) } else { None };
        let host = zone.map_or(ip.to_string(), |zone| format!("{ip}%{zone}"));
        let main = match service {
            Service::Web => return page(format!("http://{at}"), text),
            Service::SecureWeb => {
                add("The browser may warn about the certificate. That is usual for devices on your own network.");
                return page(format!("https://{at}"), text);
            }
            Service::Unknown => {
                add("This port is not in the list of well-known ports, so it is not clear which program fits.");
                return Way { text, main: None, maybe: Some(format!("http://{at}/")) };
            }
            Service::Dns | Service::Other => {
                let lookup = if service == Service::Dns { self.reverse_lookup(ip) } else { None };
                add(match lookup {
                    Some(_) => "The device is asked which name belongs to its own address (a reverse lookup).",
                    None => "No program on this computer is known to go with it.",
                });
                lookup
            }
            // These come with every Mac, and it knows which program belongs to such an address.
            Service::Ssh if self.system == System::Mac && !link_local => {
                add("It signs in with your user name on this Mac.");
                open_on_mac("Start SSH in Terminal", format!("ssh://{at}"))
            }
            Service::Vnc if self.system == System::Mac => open_on_mac("Open Screen Sharing", format!("vnc://{at}")),
            Service::Shares if self.system == System::Mac && !link_local => {
                open_on_mac("Open shared folders", format!("smb://{}", in_address(ip)))
            }
            _ if self.system != System::Windows => {
                add("This program cannot start one for it here. Copy the address to use it in your own program.");
                None
            }
            Service::Ssh | Service::Telnet => {
                let ssh = service == Service::Ssh;
                if !ssh {
                    add(unprotected);
                }
                let (name, kind) = if ssh { ("SSH", "-ssh") } else { ("Telnet", "-telnet") };
                let port = port.to_string();
                if let Some(putty) = (self.installed)(PUTTY) {
                    program(&format!("Open {name} in PuTTY"), putty, &[kind, "-P", &port, &host])
                } else if ssh {
                    let own = (self.installed)(&["System32\\OpenSSH\\ssh.exe"]);
                    add(match own {
                        Some(_) => "It signs in with your Windows user name. PuTTY, once installed, asks for a name.",
                        None => "Windows has no SSH program on this computer. Install PuTTY and try again.",
                    });
                    own.and_then(|path| program("Start SSH", path, &["-p", &port, &host]))
                } else if let Some(telnet) = (self.installed)(&["System32\\telnet.exe"]) {
                    program("Start Telnet", telnet, &[&host, &port])
                } else {
                    add("Windows has a Telnet program, but it is turned off. To turn it on, open Windows Features, \
                         tick \"Telnet Client\" and press OK. Then try again. PuTTY works too.");
                    // Windows only lets its own desktop start this one without questions.
                    let desktop = (self.installed)(&["explorer.exe"]);
                    let features = (self.installed)(&["System32\\OptionalFeatures.exe"]);
                    desktop.zip(features).and_then(|(desktop, features)| {
                        program("Open Windows Features", desktop, &[&features.to_string_lossy()])
                    })
                }
            }
            Service::Ftp => {
                add(unprotected);
                let address = format!("ftp://{at}/");
                let own = (self.installed)(FTP).or_else(|| (self.installed)(&["explorer.exe"]));
                own.and_then(|path| program("Open FTP", path, &[&address]))
            }
            Service::RemoteDesktop => (self.installed)(&["System32\\mstsc.exe"])
                .and_then(|path| program("Open Remote Desktop", path, &[&format!("/v:{at}")])),
            Service::Shares => {
                let host = match ip {
                    IpAddr::V4(_) => ip.to_string(),
                    // How Windows writes an IPv6 address where no colons are allowed.
                    IpAddr::V6(_) => format!("{}.ipv6-literal.net", host.replace(':', "-").replace('%', "s")),
                };
                (self.installed)(&["explorer.exe"])
                    .and_then(|path| program("Open shared folders", path, &[&format!("\\\\{host}")]))
            }
            Service::Vnc => {
                let viewer = (self.installed)(VNC);
                if viewer.is_none() {
                    add("No VNC viewer was found on this computer. Install one, such as TightVNC, and try again.");
                }
                viewer.and_then(|path| program("Open VNC viewer", path, &[&format!("{}::{port}", in_address(ip))]))
            }
        };
        Way { text, main, maybe: None }
    }

    /// Asks a DNS server for the name of its own address, in a command line that stays open.
    fn reverse_lookup(&self, ip: IpAddr) -> Option<(String, Action)> {
        let nslookup = "Ask for its name with nslookup";
        if self.system == System::Windows {
            let prompt = (self.installed)(&["System32\\cmd.exe"])?;
            let path = (self.installed)(&["System32\\nslookup.exe"])?;
            let ip = ip.to_string();
            return program(nslookup, prompt, &["/k", &path.to_string_lossy(), &ip, &ip]);
        }
        let dig = if self.system == System::Linux { (self.installed)(&["dig"]) } else { None };
        let (button, command) = match dig {
            Some(path) => ("Ask for its name with dig", format!("{} -x {ip} @{ip}", path.display())),
            None => (nslookup, format!("{} {ip} {ip}", (self.installed)(&["nslookup"])?.display())),
        };
        let script = format!("{command}; exec \"${{SHELL:-/bin/sh}}\"");
        if self.system == System::Mac {
            return Some((button.into(), Action::Script(script)));
        }
        let (terminal, before) =
            TERMINALS.iter().find_map(|(name, before)| Some(((self.installed)(&[name])?, before)))?;
        program(button, terminal, &[before, "/bin/sh", "-c", &script])
    }
}

const OTHER_ADDRESS: &str = "Browsers and most programs cannot open an address that starts with fe80, because it only \
                             means something on one network adapter. Use another address of this device.";

fn page(address: String, text: String) -> Way {
    let address = format!("{address}/");
    let text = if text.is_empty() { "This port answered like a web server.".into() } else { text };
    Way { text, main: Some((format!("Open {address}"), Action::Page(address))), maybe: None }
}

fn open_on_mac(button: &str, address: String) -> Option<(String, Action)> {
    program(button, "/usr/bin/open".into(), &[&address])
}

fn program(button: &str, path: PathBuf, arguments: &[&str]) -> Option<(String, Action)> {
    let arguments = arguments.iter().map(|a| a.to_string()).collect();
    Some((button.into(), Action::Program { path, arguments }))
}

fn in_address(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(ip) => ip.to_string(),
        IpAddr::V6(ip) => format!("[{ip}]"),
    }
}

#[cfg(not(windows))]
fn installed(names: &[&str]) -> Option<PathBuf> {
    const FOLDERS: &[&str] = &["/usr/bin", "/bin", "/usr/local/bin", "/usr/X11R6/bin", "/run/current-system/sw/bin"];
    let paths = names.iter().flat_map(|name| FOLDERS.iter().map(move |folder| PathBuf::from(folder).join(name)));
    paths.into_iter().find(|path| path.is_file())
}

#[cfg(windows)]
fn installed(names: &[&str]) -> Option<PathBuf> {
    let folder = |variable: &str| std::env::var_os(variable).map(PathBuf::from).filter(|path| path.is_absolute());
    let folders = [
        folder("SystemRoot"),
        folder("ProgramFiles"),
        folder("ProgramFiles(x86)"),
        folder("LOCALAPPDATA").map(|path| path.join("Programs")),
    ];
    let paths = names.iter().flat_map(|name| folders.iter().flatten().map(move |folder| folder.join(name)));
    paths.into_iter().find(|path| path.is_file())
}

fn zone(ip: IpAddr) -> Option<u32> {
    crate::neighbours::table().into_iter().find(|(other, ..)| IpAddr::V6(*other) == ip).map(|(_, index, _)| index)
}

#[cfg(test)]
mod tests {
    use super::*;

    const EVERYTHING: fn(&[&str]) -> Option<PathBuf> = |names| Some(PathBuf::from(names[0]));
    const WINDOWS: fn(&[&str]) -> Option<PathBuf> = |names| {
        let own = names[0].starts_with("System32") || names[0] == "explorer.exe";
        (own && names[0] != "System32\\telnet.exe").then(|| PathBuf::from(names[0]))
    };

    fn way(installed: fn(&[&str]) -> Option<PathBuf>, ip: &str, port: u16, banner: &str) -> Way {
        let purpose = services::name(Proto::Tcp, port);
        let finder = Finder { system: System::Windows, installed: &installed, zone: &|_| Some(7) };
        finder.way_to(ip.parse().unwrap(), Some(port), banner, purpose)
    }

    /// The program with its arguments, or the address of the page.
    fn opens(way: &Way) -> String {
        match &way.main {
            Some((_, Action::Page(address))) => address.clone(),
            Some((_, Action::Program { path, arguments })) => format!("{} {}", path.display(), arguments.join(" ")),
            Some((_, Action::Script(line))) => line.clone(),
            None => String::new(),
        }
    }

    #[test]
    fn each_port_opens_with_what_fits() {
        for (port, banner, wanted) in [
            (443, "", "https://10.0.0.5:443/"),
            (8080, "", "http://10.0.0.5:8080/"),
            (8006, "", "https://10.0.0.5:8006/"),
            (8006, "HTTP/1.0 301 Moved", "https://10.0.0.5:8006/"),
            (10000, "", "https://10.0.0.5:10000/"),
            (22, "", "PuTTY\\putty.exe -ssh -P 22 10.0.0.5"),
            (2222, "", "PuTTY\\putty.exe -ssh -P 2222 10.0.0.5"),
            (23, "", "PuTTY\\putty.exe -telnet -P 23 10.0.0.5"),
            (21, "", "FileZilla FTP Client\\filezilla.exe ftp://10.0.0.5:21/"),
            (3389, "", "System32\\mstsc.exe /v:10.0.0.5:3389"),
            (445, "", "explorer.exe \\\\10.0.0.5"),
            (5901, "", "TightVNC\\tvnviewer.exe 10.0.0.5::5901"),
            (53, "", "System32\\cmd.exe /k System32\\nslookup.exe 10.0.0.5 10.0.0.5"),
            (9100, "", ""),
            // What it says counts more than the number.
            (4022, "SSH-2.0-dropbear", "PuTTY\\putty.exe -ssh -P 4022 10.0.0.5"),
            (23, "HTTP/1.1 200 OK", "http://10.0.0.5:23/"),
        ] {
            let way = way(EVERYTHING, "10.0.0.5", port, banner);
            assert_eq!((opens(&way).as_str(), way.maybe), (wanted, None), "{port}");
        }
        let unknown = way(EVERYTHING, "10.0.0.5", 4022, "");
        assert_eq!((unknown.main, unknown.maybe.as_deref()), (None, Some("http://10.0.0.5:4022/")));
    }

    #[test]
    fn an_address_of_ones_own_only_leads_to_the_browser() {
        let own = |typed: &str, ip: &str| own_address(typed, ip.parse().unwrap(), 8006);
        for (typed, ip, wanted) in [
            ("https://{address}:{port}/", "10.0.0.5", "https://10.0.0.5:8006/"),
            (" http://{address}/admin?p={port} ", "10.0.0.5", "http://10.0.0.5/admin?p=8006"),
            ("https://{address}:{port}", "2001:db8::5", "https://[2001:db8::5]:8006"),
            ("HTTPS://wiki.example/{address}", "10.0.0.5", "HTTPS://wiki.example/10.0.0.5"),
        ] {
            assert_eq!(own(typed, ip).unwrap(), wanted);
        }
        for typed in [
            "",
            "{address}",
            "https://",
            "https:///x",
            "http://:80",
            "javascript:alert(1)",
            "file:///c:/windows",
            "ms-settings:x",
            "\\\\server\\share",
            "http://admin:secret@{address}/",
            "http://{address}/ x",
            "http://{address}/\"x",
            "http://{name}/",
            "http://{address/",
            &format!("http://{{address}}/{}", "x".repeat(600)),
        ] {
            assert!(own(typed, "10.0.0.5").is_err(), "{typed}");
        }
        assert!(!fits("http://{address}/", "fe80::1".parse().unwrap()));
        assert!(fits("http://wiki.example/", "fe80::1".parse().unwrap()));
        assert!(fits("http://{address}/", "10.0.0.5".parse().unwrap()));
    }

    #[test]
    fn a_missing_program_is_explained() {
        let telnet = way(WINDOWS, "10.0.0.5", 23, "");
        assert_eq!(opens(&telnet), "explorer.exe System32\\OptionalFeatures.exe");
        assert!(telnet.text.contains("tick \"Telnet Client\"") && telnet.text.contains("unprotected"));
        assert_eq!(opens(&way(WINDOWS, "10.0.0.5", 22, "")), "System32\\OpenSSH\\ssh.exe -p 22 10.0.0.5");
        assert_eq!(opens(&way(WINDOWS, "10.0.0.5", 21, "")), "explorer.exe ftp://10.0.0.5:21/");
        let vnc = way(WINDOWS, "10.0.0.5", 5900, "");
        assert!(vnc.main.is_none() && vnc.text.contains("TightVNC"));
    }

    #[test]
    fn ipv6_addresses_are_written_as_each_program_wants() {
        let opened = |ip, port| opens(&way(EVERYTHING, ip, port, ""));
        assert_eq!(opened("2001:db8::5", 80), "http://[2001:db8::5]:80/");
        assert_eq!(opened("2001:db8::5", 445), "explorer.exe \\\\2001-db8--5.ipv6-literal.net");
        assert_eq!(opened("fe80::5", 445), "explorer.exe \\\\fe80--5s7.ipv6-literal.net");
        assert_eq!(opened("fe80::5", 22), "PuTTY\\putty.exe -ssh -P 22 fe80::5%7");
        let web = way(EVERYTHING, "fe80::5", 80, "");
        assert!(web.main.is_none() && web.maybe.is_none() && web.text.contains("another address"));
        let device = |ip: &str| way_to(ip.parse().unwrap(), None, "", None);
        assert_eq!(opens(&device("10.0.0.5")), "http://10.0.0.5/");
        assert_eq!(opens(&device("fe80::1")), "");
    }

    #[test]
    fn a_mac_opens_what_it_has_and_others_only_explain() {
        for (system, ip, port, wanted) in [
            (System::Mac, "10.0.0.5", 22, "/usr/bin/open ssh://10.0.0.5:22"),
            (System::Mac, "fd00::5", 22, "/usr/bin/open ssh://[fd00::5]:22"),
            (System::Mac, "10.0.0.5", 5900, "/usr/bin/open vnc://10.0.0.5:5900"),
            (System::Mac, "fd00::5", 445, "/usr/bin/open smb://[fd00::5]"),
            (System::Mac, "10.0.0.5", 3389, ""),
            (System::Mac, "fe80::5", 22, ""),
            (System::Mac, "10.0.0.5", 80, "http://10.0.0.5:80/"),
            (System::Mac, "10.0.0.5", 53, "nslookup 10.0.0.5 10.0.0.5; exec \"${SHELL:-/bin/sh}\""),
            (
                System::Linux,
                "fd00::5",
                53,
                "x-terminal-emulator -e /bin/sh -c dig -x fd00::5 @fd00::5; exec \"${SHELL:-/bin/sh}\"",
            ),
            (
                System::Other,
                "10.0.0.5",
                53,
                "x-terminal-emulator -e /bin/sh -c nslookup 10.0.0.5 10.0.0.5; exec \"${SHELL:-/bin/sh}\"",
            ),
            (System::Linux, "fe80::5", 53, ""),
            (System::Other, "10.0.0.5", 22, ""),
            (System::Other, "10.0.0.5", 80, "http://10.0.0.5:80/"),
        ] {
            let finder = Finder { system, installed: &EVERYTHING, zone: &|_| Some(7) };
            let way = finder.way_to(ip.parse().unwrap(), Some(port), "", Some("test"));
            assert_eq!(opens(&way), wanted, "{system:?} {ip} {port}");
        }
        let none: fn(&[&str]) -> Option<PathBuf> = |names| (names[0] != "dig").then(|| PathBuf::from(names[0]));
        let finder = Finder { system: System::Linux, installed: &none, zone: &|_| None };
        let way = finder.way_to("10.0.0.5".parse().unwrap(), Some(53), "", Some("DNS"));
        assert!(opens(&way).contains("nslookup 10.0.0.5"));
        let finder = Finder { system: System::Linux, installed: &|_| None, zone: &|_| None };
        let way = finder.way_to("10.0.0.5".parse().unwrap(), Some(53), "", Some("DNS"));
        assert!(way.main.is_none() && way.text.contains("No program"));
    }
}
