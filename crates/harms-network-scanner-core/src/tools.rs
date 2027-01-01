//! Questions about one device: ping, trace route, the name of an address, who owns a domain, and whether a DNS
//! server answers. The usual programs of the computer do most of it, started by their full path with nothing
//! but an address, and what they say is shown as it is. Everything that comes back is text from a stranger.

use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV6};
use std::path::PathBuf;
use std::process::Stdio;
use std::str::FromStr;
use std::time::Duration;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::time::timeout;

use crate::probe::clean_lines;
use crate::target::TargetSpec;
use crate::types::word_enum;
use crate::ways::{OWN, System, installed, zone};
use crate::{Error, Result, invalid, net};

/// Far more than any of these programs says.
pub const MOST_TEXT: usize = 20_000;
const MOST_SUMMARY: usize = 1000;
/// The name that a DNS server is asked for.
pub const KNOWN_NAME: &str = "google.com";
/// A route of 30 steps that all stay silent takes three minutes.
const LONGEST: Duration = Duration::from_secs(240);
const WHOIS_LIMIT: Duration = Duration::from_secs(15);
const DNS_LIMIT: Duration = Duration::from_secs(2);
const WHOIS_PORT: u16 = 43;
const DNS_PORT: u16 = 53;
/// Knows which registry looks after which ending.
const WHOIS_START: &str = "whois.iana.org";

word_enum!(
    /// The words are those in a file with scans.
    Kind { Ping = "ping", Traceroute = "traceroute", Dns = "dns", Whois = "whois" }
);

impl Kind {
    /// Each is about one address or name, and only a domain has an owner.
    pub fn suits(self, target: &str) -> bool {
        let Ok(target) = target.parse::<TargetSpec>() else { return false };
        if self == Self::Whois { target.is_domain() } else { target.is_single() }
    }
}

/// What the person asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Question {
    Ping(IpAddr),
    Route(IpAddr),
    /// The name that belongs to this address.
    Name(IpAddr),
    /// What the DNS server at this address says about a name from `dns_name`, asked with or without recursion.
    Server(IpAddr, String, Recursion),
    /// A domain from `domain_of`.
    Whois(String),
}

/// Whether a DNS server is asked to find the answer itself, or only for what it knows already.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Recursion {
    Wanted,
    Without,
}

/// The answer, which can be kept with a scan.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Check {
    /// In the history of this computer.
    #[serde(skip)]
    pub id: i64,
    pub kind: Kind,
    pub target: String,
    /// The DNS server that was asked, when that is what it was about.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server: Option<IpAddr>,
    pub at: DateTime<Utc>,
    /// What it means, when the program can tell, with one sentence or more on each line.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub summary: String,
    #[serde(default)]
    pub text: String,
}

impl Question {
    pub fn kind(&self) -> Kind {
        match self {
            Self::Ping(_) => Kind::Ping,
            Self::Route(_) => Kind::Traceroute,
            Self::Name(_) | Self::Server(..) => Kind::Dns,
            Self::Whois(_) => Kind::Whois,
        }
    }

    fn target(&self) -> String {
        match self {
            Self::Ping(ip) | Self::Route(ip) | Self::Name(ip) => ip.to_string(),
            Self::Server(_, name, _) => name.clone(),
            Self::Whois(domain) => domain.clone(),
        }
    }

    /// Asks, and hands over what there is so far every time there is more. Dropping it stops the program that runs.
    pub async fn ask(&self, mut so_far: impl FnMut(&str)) -> Result<Check> {
        let at = Utc::now();
        let (mut summary, mut server) = (String::new(), None);
        let text = match self {
            Self::Whois(domain) => {
                if !Kind::Whois.suits(domain) {
                    return Err(invalid("whois is only for a domain name such as example.com"));
                }
                match whois(domain, WHOIS_START, WHOIS_PORT).await? {
                    Some(text) => text,
                    None => {
                        summary = NO_WHOIS.into();
                        String::new()
                    }
                }
            }
            Self::Server(ip, name, recursion) => {
                if dns_name(name).as_ref() != Some(name) {
                    return Err(invalid("type a name such as example.com"));
                }
                server = Some(*ip);
                summary = ask_server(*ip, DNS_PORT, name, *recursion, zone).await.say(name, *recursion);
                // The answer is known already, so this only shows the details.
                match self.command(OWN, &installed, &zone) {
                    Some((path, arguments)) => run(path, &arguments, &mut so_far).await?,
                    None => String::new(),
                }
            }
            _ => {
                let (path, arguments) = self.command(OWN, &installed, &zone).ok_or_else(|| self.missing())?;
                run(path, &arguments, &mut so_far).await?
            }
        };
        Ok(Check { id: 0, kind: self.kind(), target: self.target(), server, at, summary, text: short(&text) })
    }

    fn missing(&self) -> Error {
        let name = match self {
            Self::Ping(_) => "ping",
            Self::Route(_) => "traceroute",
            _ => "nslookup",
        };
        invalid(format!("the program \"{name}\" is not on this computer; install it and try again"))
    }

    /// The program and what it is told.
    fn command(
        &self,
        system: System,
        installed: &dyn Fn(&[&str]) -> Option<PathBuf>,
        zone: &dyn Fn(IpAddr) -> Option<u32>,
    ) -> Option<(PathBuf, Vec<String>)> {
        let (Self::Ping(ip) | Self::Route(ip) | Self::Name(ip) | Self::Server(ip, ..)) = self else { return None };
        let host = match ip {
            IpAddr::V6(v6) if v6.is_unicast_link_local() => zone(*ip).map(|zone| format!("{ip}%{zone}")),
            _ => None,
        };
        let host = host.unwrap_or_else(|| ip.to_string());
        let windows = system == System::Windows;
        // Everywhere else one program knows both kinds of addresses.
        let apart = ip.is_ipv6() && matches!(system, System::Mac | System::Other);
        let with = |names: &[&str], arguments: &[&str]| {
            Some((installed(names)?, arguments.iter().map(|a| a.to_string()).collect()))
        };
        match self {
            Self::Ping(_) if windows => with(&["System32\\PING.EXE"], &["-n", "4", &host]),
            Self::Ping(_) => with(if apart { &["ping6"] } else { &["ping"] }, &["-c", "4", &host]),
            Self::Route(_) if windows => with(&["System32\\TRACERT.EXE"], &["-w", "1000", &host]),
            Self::Route(_) => with(if apart { &["traceroute6"] } else { &["traceroute"] }, &["-w", "2", &host])
                .or_else(|| if system == System::Linux { with(&["tracepath"], &[&host]) } else { None }),
            _ => {
                let dig = system == System::Linux;
                let nslookup: &[&str] = if windows { &["System32\\nslookup.exe"] } else { &["nslookup"] };
                if let Self::Server(_, name, recursion) = self {
                    // The dot keeps nslookup from adding the domain of this computer.
                    let whole = format!("{name}.");
                    let server = format!("@{host}");
                    let (for_dig, for_nslookup): (&[&str], &[&str]) = match recursion {
                        Recursion::Wanted => (&[name, &server], &[&whole, &host]),
                        Recursion::Without => (&[name, &server, "+norecurse"], &["-norecurse", &whole, &host]),
                    };
                    let asked = dig.then(|| with(&["dig"], for_dig)).flatten();
                    asked.or_else(|| with(nslookup, for_nslookup))
                } else {
                    // The name of an address says nothing about the adapter.
                    let ip = ip.to_string();
                    dig.then(|| with(&["dig"], &["-x", &ip])).flatten().or_else(|| with(nslookup, &[&ip]))
                }
            }
        }
    }
}

/// A few sentences at most, without anything that could harm.
pub fn short_summary(text: &str) -> String {
    clean_lines(text).chars().take(MOST_SUMMARY).collect()
}

pub const NO_WHOIS: &str = "No whois service is known for this ending. Some registries have closed theirs; look \
                            the domain up on the web page of ICANN instead.";

/// As much as is kept, without anything that could harm.
pub fn short(text: &str) -> String {
    clean_lines(text).chars().take(MOST_TEXT).collect()
}

/// A name that a DNS server can be asked for, and that no program takes for an option.
pub fn dns_name(typed: &str) -> Option<String> {
    let name = typed.trim().trim_end_matches('.').to_ascii_lowercase();
    let good = |label: &str| {
        (1..=63).contains(&label.len()) && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    };
    let whole = name.len() <= 250 && !name.starts_with('-') && name.split('.').all(good);
    (whole && name.parse::<IpAddr>().is_err() && Kind::Dns.suits(&name)).then_some(name)
}

/// The domain that a DNS server with this name most likely looks after, also on an own network.
pub fn own_domain(name: &str) -> Option<String> {
    domain_of(name).or_else(|| dns_name(name)?.split_once('.').map(|(_, domain)| domain.to_string()))
}

/// The domain that a name belongs to, or nothing when no registry knows it. `www.example.co.uk` is part of
/// `example.co.uk`.
pub fn domain_of(name: &str) -> Option<String> {
    /// For networks at home and at work, and for the names of addresses.
    const PRIVATE: &[&str] = &[
        "local",
        "localdomain",
        "localhost",
        "lan",
        "home",
        "internal",
        "intranet",
        "private",
        "corp",
        "arpa",
        "test",
        "example",
        "invalid",
        "workgroup",
        "onion",
        "alt",
    ];
    /// Many countries hand out names below one of these.
    const BELOW: &[&str] = &[
        "co", "com", "net", "org", "gov", "gob", "gouv", "edu", "ac", "mil", "or", "ne", "go", "nom", "ltd", "plc",
        "sch", "school", "nhs", "id", "web", "info", "biz",
    ];
    let name = name.trim().trim_end_matches('.').to_ascii_lowercase();
    if !Kind::Whois.suits(&name) {
        return None;
    }
    let labels: Vec<&str> = name.split('.').collect();
    let [.., second, last] = labels[..] else { return None };
    if PRIVATE.contains(&last) || last.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let count = if last.len() == 2 && BELOW.contains(&second) { 3 } else { 2 };
    (labels.len() >= count).then(|| labels[labels.len() - count..].join("."))
}

/// What was said when the call went out. Nobody answers it, so more cannot be known.
pub const WOKEN: &str = "The wake-up call is sent. Starting can take a minute or more; ping the device then. It only \
                         works when Wake on LAN is turned on in that device, and mostly only by cable.";

/// Sends the Wake on LAN call for a network adapter, on the own network where the device was seen.
pub async fn wake(ip: IpAddr, mac: &str) -> Result<()> {
    let packet = magic(mac).ok_or_else(|| invalid("without a MAC address the device cannot be woken"))?;
    let list = crate::runner::blocking(|| Ok(net::interfaces())).await?;
    let places = places(ip, &list);
    if places.is_empty() {
        return Err(invalid(format!("{ip} is not on your own network now, and Wake on LAN does not go further")));
    }
    let mut problem = None;
    let mut sent = false;
    for (from, to) in places {
        let sending = async {
            // From this address, or else a computer with more adapters could pick another one.
            let socket = UdpSocket::bind((from, 0)).await?;
            socket.set_broadcast(true)?;
            for port in [9, 7] {
                socket.send_to(&packet, (to, port)).await?;
            }
            io::Result::Ok(())
        };
        match sending.await {
            Ok(()) => sent = true,
            Err(error) => problem = Some(error),
        }
    }
    match problem {
        Some(error) if !sent => Err(error.into()),
        _ => Ok(()),
    }
}

/// Six times FF, and then the MAC address sixteen times.
fn magic(mac: &str) -> Option<Vec<u8>> {
    let parts: Option<Vec<u8>> = mac
        .split([':', '-'])
        .map(|part| u8::from_str_radix(part, 16).ok().filter(|_| part.len() == 2 && !part.starts_with('+')))
        .collect();
    let mac = parts.filter(|mac| mac.len() == 6 && mac.iter().any(|byte| *byte != 0))?;
    Some([vec![0xff; 6], mac.repeat(16)].concat())
}

/// The own address to send from and the broadcast address to send to, for each network that the device can be on.
fn places(ip: IpAddr, list: &[net::Interface]) -> Vec<(Ipv4Addr, Ipv4Addr)> {
    let adapters = list.iter().filter(|i| i.up && !i.loopback);
    let on_it = adapters.filter(|i| i.networks.iter().any(|n| n.contains(ip)));
    // The call itself goes by IPv4 to everybody there, also for a device that was found by IPv6.
    let networks = on_it.flat_map(|i| i.networks.iter()).filter(|n| ip.is_ipv6() || n.contains(ip));
    networks
        .filter_map(|n| Some((if let IpAddr::V4(own) = n.address { own } else { return None }, n.ends()?[1])))
        .collect()
}

async fn run(path: PathBuf, arguments: &[String], so_far: &mut impl FnMut(&str)) -> Result<String> {
    let mut command = tokio::process::Command::new(&path);
    command.args(arguments).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).kill_on_drop(true);
    #[cfg(windows)]
    command.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    let failed = |error: io::Error| invalid(format!("{} could not be started: {error}", path.display()));
    let mut child = command.spawn().map_err(failed)?;
    let (mut out, mut errors) = (child.stdout.take(), child.stderr.take());
    let mut said = Vec::new();
    let reading = async {
        loop {
            let (mut first, mut second) = ([0; 4096], [0; 4096]);
            let count = tokio::select! {
                count = next(&mut out, &mut first), if out.is_some() => { said.extend(&first[..count]); count }
                count = next(&mut errors, &mut second), if errors.is_some() => { said.extend(&second[..count]); count }
                else => break,
            };
            if said.len() > MOST_TEXT * 4 {
                break;
            }
            if count > 0 {
                so_far(&short(&decoded(&said)));
            }
        }
    };
    let late = timeout(LONGEST, reading).await.is_err();
    // Nothing happens when it has ended already.
    let _ = child.start_kill();
    let _ = child.wait().await;
    let mut text = decoded(&said);
    if late {
        text.push_str("\n(stopped, because it took too long)");
    }
    Ok(text)
}

/// Reads once, and forgets the pipe when it has ended.
async fn next(from: &mut Option<impl AsyncRead + Unpin>, buffer: &mut [u8]) -> usize {
    let Some(pipe) = from else { return 0 };
    let count = pipe.read(buffer).await.unwrap_or(0);
    if count == 0 {
        *from = None;
    }
    count
}

#[cfg(not(windows))]
fn decoded(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// The programs of Windows write in the letters of the old command prompt.
#[cfg(windows)]
fn decoded(bytes: &[u8]) -> String {
    use windows_sys::Win32::Globalization::{CP_OEMCP, MultiByteToWideChar};
    if let Ok(text) = std::str::from_utf8(bytes) {
        return text.into();
    }
    let mut wide = vec![0u16; bytes.len()];
    let room = wide.len() as i32;
    // SAFETY: both lengths are those of the buffers, and a letter never needs more places than it had bytes.
    let count =
        unsafe { MultiByteToWideChar(CP_OEMCP, 0, bytes.as_ptr(), bytes.len() as i32, wide.as_mut_ptr(), room) };
    String::from_utf16_lossy(&wide[..count.max(0) as usize])
}

/// What a DNS server said, and whether it offers recursion to who asked. That is unknown when it said nothing.
#[derive(Debug, Clone, PartialEq)]
struct Reply {
    heard: Heard,
    offers: Option<bool>,
    /// It looks after the domain itself.
    own: bool,
}

const SILENCE: Reply = Reply { heard: Heard::Silence, offers: None, own: false };

impl Reply {
    fn say(&self, name: &str, asked: Recursion) -> String {
        let question = match asked {
            Recursion::Wanted => "Recursive query: it was asked to find the answer itself, also on the internet.",
            Recursion::Without => {
                "Iterative query: it was asked only for what it knows already. That works for the domains of this \
                 server itself, and not necessarily for others."
            }
        };
        let offers = self.offers.map(|offers| match offers {
            true => {
                "It offers recursion to this computer. That is right for a DNS server of your own network. One that \
                 answers everybody on the internet should not offer it, because others can abuse it."
            }
            false => {
                "It does not offer recursion to this computer. That is right for a server that answers everybody on \
                 the internet. A DNS server of your own network needs it."
            }
        });
        let own = match self.heard {
            _ if self.own => Some("It looks after this domain itself."),
            Heard::Address(_) | Heard::Others | Heard::Nothing => Some("It does not look after this domain itself."),
            Heard::Error(_) | Heard::Silence => None,
        };
        let own = own.filter(|_| asked == Recursion::Without);
        [Some(question.to_string()), Some(self.heard.say(name)), own.map(str::to_string), offers.map(str::to_string)]
            .into_iter()
            .flatten()
            .collect::<Vec<_>>()
            .join("\n")
    }
}

/// What a DNS server made of the question.
#[derive(Debug, Clone, PartialEq)]
enum Heard {
    Address(IpAddr),
    /// No address, but servers that know more.
    Others,
    Nothing,
    Error(&'static str),
    Silence,
}

impl Heard {
    fn say(&self, name: &str) -> String {
        match self {
            Self::Address(ip) => format!("The DNS server works: it says that {name} is at {ip}."),
            Self::Others => {
                format!("The DNS server is alive. It gave no address for {name}, but named other DNS servers to ask.")
            }
            Self::Nothing => format!("The DNS server is alive, but it gave no address for {name}."),
            Self::Error(error) => format!(
                "The DNS server is alive, but it answered with an error: {error}. That is usual for a server without \
                 internet access, or one that does not answer everybody."
            ),
            Self::Silence => "The port is open, but no DNS answer came back.".into(),
        }
    }
}

/// Once by UDP as usual, once more because a packet can get lost, and then by TCP, where the scan found the port.
async fn ask_server(
    ip: IpAddr,
    port: u16,
    name: &str,
    recursion: Recursion,
    zone: impl Fn(IpAddr) -> Option<u32>,
) -> Reply {
    let at = match ip {
        IpAddr::V6(v6) if v6.is_unicast_link_local() => {
            SocketAddrV6::new(v6, port, 0, zone(ip).unwrap_or_default()).into()
        }
        _ => SocketAddr::new(ip, port),
    };
    let question = question(name, recursion);
    for _ in 0..2 {
        if let Ok(Ok(reply)) = timeout(DNS_LIMIT, by_udp(at, &question)).await {
            return reply;
        }
    }
    timeout(DNS_LIMIT * 2, by_tcp(at, &question)).await.ok().and_then(io::Result::ok).unwrap_or(SILENCE)
}

async fn by_udp(at: SocketAddr, question: &[u8]) -> io::Result<Reply> {
    let any: IpAddr = if at.is_ipv6() { [0u16; 8].into() } else { [0u8; 4].into() };
    let socket = UdpSocket::bind((any, 0)).await?;
    socket.connect(at).await?;
    socket.send(question).await?;
    let mut buffer = [0; 4096];
    loop {
        let count = socket.recv(&mut buffer).await?;
        if let Some(reply) = understand(&buffer[..count], question) {
            return Ok(reply);
        }
    }
}

async fn by_tcp(at: SocketAddr, question: &[u8]) -> io::Result<Reply> {
    let mut stream = TcpStream::connect(at).await?;
    let mut packet = (question.len() as u16).to_be_bytes().to_vec();
    packet.extend(question);
    stream.write_all(&packet).await?;
    let length = stream.read_u16().await?;
    let mut answer = vec![0; length.into()];
    stream.read_exact(&mut answer).await?;
    Ok(understand(&answer, question).unwrap_or(SILENCE))
}

/// Asks for the IPv4 address of a name from `dns_name`.
fn question(name: &str, recursion: Recursion) -> Vec<u8> {
    // Another number each time, so that an answer to somebody else's question is not taken for this one.
    let number = Utc::now().timestamp_subsec_micros() as u16;
    let mut packet = number.to_be_bytes().to_vec();
    packet.extend([u8::from(recursion == Recursion::Wanted), 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    for label in name.split('.') {
        packet.push(label.len() as u8);
        packet.extend(label.as_bytes());
    }
    packet.extend([0, 0, 1, 0, 1]);
    packet
}

/// Nothing when this is no answer to the question.
fn understand(answer: &[u8], question: &[u8]) -> Option<Reply> {
    let head = answer.get(..12)?;
    if head[..2] != question[..2] || head[2] & 0x80 == 0 {
        return None;
    }
    let heard = match head[3] & 0x0f {
        0 => found(answer).unwrap_or(Heard::Nothing),
        2 => Heard::Error("server failed"),
        3 => Heard::Error("name not found"),
        5 => Heard::Error("refused"),
        _ => Heard::Error("it could not handle the question"),
    };
    Some(Reply { heard, offers: Some(head[3] & 0x80 != 0), own: head[2] & 0x04 != 0 })
}

/// The first address in the answer, or else whether it names other servers.
fn found(answer: &[u8]) -> Option<Heard> {
    let number = |at: usize| Some(u16::from_be_bytes(answer.get(at..at + 2)?.try_into().ok()?));
    let after_name = |mut at: usize| loop {
        match *answer.get(at)? {
            0 => return Some(at + 1),
            // The rest of the name stands somewhere else.
            length if length >= 0xc0 => return Some(at + 2),
            length => at += usize::from(length) + 1,
        }
    };
    let mut at = 12;
    for _ in 0..number(4)? {
        at = after_name(at)? + 4;
    }
    let answers = number(6)?;
    for count in 0..u32::from(answers) + u32::from(number(8)?) {
        at = after_name(at)?;
        let (kind, length) = (number(at)?, usize::from(number(at + 8)?));
        let data = answer.get(at + 10..at + 10 + length)?;
        match (kind, <[u8; 4]>::try_from(data)) {
            (1, Ok(ip)) if count < answers.into() => return Some(Heard::Address(ip.into())),
            (2, _) if count >= answers.into() && answers == 0 => return Some(Heard::Others),
            _ => {}
        }
        at += 10 + length;
    }
    None
}

/// Finds the registry first, and then asks it. Nothing when none is known.
async fn whois(domain: &str, start: &str, port: u16) -> Result<Option<String>> {
    let told = ask_whois(start, port, domain).await?;
    let Some(registry) = registry(&told) else { return Ok(None) };
    // These two show little or too much when they only get the name.
    let question = match registry {
        "whois.verisign-grs.com" => format!("domain {domain}"),
        "whois.denic.de" => format!("-T dn,ace {domain}"),
        _ => domain.to_string(),
    };
    Ok(Some(format!("{registry}:\n\n{}", ask_whois(registry, port, &question).await?)))
}

fn registry(told: &str) -> Option<&str> {
    let mut facts = told.lines().filter_map(|line| line.split_once(':'));
    let (_, name) = facts.find(|(what, _)| matches!(what.trim(), "refer" | "whois"))?;
    Some(name.trim()).filter(|name| Kind::Whois.suits(name))
}

async fn ask_whois(server: &str, port: u16, question: &str) -> Result<String> {
    let asking = async {
        let mut stream = TcpStream::connect((server, port)).await?;
        stream.write_all(format!("{question}\r\n").as_bytes()).await?;
        let mut answer = Vec::new();
        // Some close the connection roughly after their last word.
        let end = stream.take(MOST_TEXT as u64 * 4).read_to_end(&mut answer).await;
        if answer.is_empty() { end.and(Err(io::ErrorKind::UnexpectedEof.into())) } else { Ok(answer) }
    };
    match timeout(WHOIS_LIMIT, asking).await {
        Ok(Ok(answer)) => Ok(String::from_utf8_lossy(&answer).into_owned()),
        Ok(Err(error)) => Err(invalid(format!("{server} could not be asked: {error}"))),
        Err(_) => Err(invalid(format!("{server} did not answer in time"))),
    }
}

#[cfg(test)]
mod tests {
    use tokio::net::TcpListener;

    use super::*;

    fn told(question: Question, system: System, has: &[&str]) -> String {
        let installed = |names: &[&str]| names.iter().find(|name| has.contains(name)).map(PathBuf::from);
        question
            .command(system, &installed, &|_| Some(7))
            .map_or(String::new(), |(path, arguments)| format!("{} {}", path.display(), arguments.join(" ")))
    }

    #[test]
    fn each_system_uses_its_own_programs() {
        use Question::{Name, Ping, Route};
        let server = |ip| Question::Server(ip, KNOWN_NAME.into(), Recursion::Wanted);
        let without = |ip| Question::Server(ip, "example.com".into(), Recursion::Without);
        let all = ["System32\\PING.EXE", "System32\\TRACERT.EXE", "System32\\nslookup.exe", "ping", "ping6"];
        let all = [&all[..], &["traceroute", "traceroute6", "tracepath", "nslookup", "dig"]].concat();
        let (v4, v6, near): (IpAddr, IpAddr, IpAddr) =
            ("10.0.0.5".parse().unwrap(), "fd00::5".parse().unwrap(), "fe80::5".parse().unwrap());
        for (question, system, wanted) in [
            (Ping(v4), System::Windows, "System32\\PING.EXE -n 4 10.0.0.5"),
            (Ping(near), System::Windows, "System32\\PING.EXE -n 4 fe80::5%7"),
            (Ping(v6), System::Linux, "ping -c 4 fd00::5"),
            (Ping(v6), System::Mac, "ping6 -c 4 fd00::5"),
            (Route(v4), System::Windows, "System32\\TRACERT.EXE -w 1000 10.0.0.5"),
            (Route(v4), System::Mac, "traceroute -w 2 10.0.0.5"),
            (Route(v6), System::Other, "traceroute6 -w 2 fd00::5"),
            (Name(v4), System::Windows, "System32\\nslookup.exe 10.0.0.5"),
            (Name(v4), System::Linux, "dig -x 10.0.0.5"),
            (Name(near), System::Mac, "nslookup fe80::5"),
            (server(v4), System::Windows, "System32\\nslookup.exe google.com. 10.0.0.5"),
            (without(v4), System::Windows, "System32\\nslookup.exe -norecurse example.com. 10.0.0.5"),
            (without(v4), System::Linux, "dig example.com @10.0.0.5 +norecurse"),
            (server(v4), System::Other, "nslookup google.com. 10.0.0.5"),
            (server(near), System::Linux, "dig google.com @fe80::5%7"),
            (Question::Whois("a.b".into()), System::Linux, ""),
        ] {
            assert_eq!(told(question, system, &all), wanted);
        }
        assert_eq!(told(Route(v4), System::Linux, &["tracepath"]), "tracepath 10.0.0.5");
        assert_eq!(told(Route(v4), System::Mac, &["tracepath"]), "");
        assert_eq!(told(server(v4), System::Linux, &["nslookup"]), "nslookup google.com. 10.0.0.5");
    }

    #[test]
    fn only_a_domain_has_an_owner() {
        for (name, domain) in [
            ("www.example.com", "example.com"),
            ("Example.COM.", "example.com"),
            ("a.b.example.co.uk", "example.co.uk"),
            ("example.ca", "example.ca"),
            ("co.uk", ""),
            ("nas", ""),
            ("nas.local", ""),
            ("pc.office.lan", ""),
            ("5.0.0.10.in-addr.arpa", ""),
            ("10.0.0.5", ""),
            ("2001:db8::5", ""),
            ("a.com b.com", ""),
            ("-T.example", ""),
            ("a.com\r\nb", ""),
            ("", ""),
        ] {
            assert_eq!(domain_of(name).unwrap_or_default(), domain, "{name}");
        }
        assert!(Kind::Ping.suits("10.0.0.5") && !Kind::Ping.suits("10.0.0.0/24") && !Kind::Dns.suits("a, b"));
    }

    #[test]
    fn a_dns_server_is_asked_for_names_only() {
        for (typed, name) in [
            (" Example.COM. ", "example.com"),
            ("office.lan", "office.lan"),
            ("lan", "lan"),
            ("_ldap._tcp.office.lan", "_ldap._tcp.office.lan"),
            ("-type=any", ""),
            ("a b", ""),
            ("a..b", ""),
            ("@10.0.0.1", ""),
            ("+trace", ""),
            ("10.0.0.5", ""),
            ("a.com\r\nb", ""),
            ("", ""),
        ] {
            assert_eq!(dns_name(typed).unwrap_or_default(), name, "{typed}");
        }
        for (name, domain) in
            [("ns1.example.com", "example.com"), ("dc1.office.lan", "office.lan"), ("nas", ""), ("", "")]
        {
            assert_eq!(own_domain(name).unwrap_or_default(), domain, "{name}");
        }
    }

    #[test]
    fn a_wake_up_call_goes_to_the_own_network() {
        let packet = magic("00:11:22:aa:bb:cc").unwrap();
        assert_eq!((packet.len(), &packet[4..13]), (102, &[255, 255, 0, 0x11, 0x22, 0xaa, 0xbb, 0xcc, 0][..]));
        assert_eq!(magic("00-11-22-AA-BB-CC"), Some(packet));
        for bad in ["", "00:11:22:aa:bb", "00:11:22:aa:bb:cc:dd", "00:00:00:00:00:00", "+1:11:22:aa:bb:cc", "x"] {
            assert_eq!(magic(bad), None, "{bad}");
        }
        let network = |address: &str, prefix| net::Network { address: address.parse().unwrap(), prefix };
        let adapter = net::Interface {
            index: 1,
            name: "LAN".into(),
            device: String::new(),
            label: String::new(),
            state: String::new(),
            up: true,
            loopback: false,
            mac: None,
            networks: vec![network("192.168.1.9", 24), network("fe80::9", 64), network("10.0.0.9", 16)],
            gateways: Vec::new(),
            gateway_mac: None,
            default: true,
            notes: Vec::new(),
        };
        let other = net::Interface { networks: vec![network("172.16.0.1", 24)], ..adapter.clone() };
        let list = [adapter, other];
        let to = |ip: &str| places(ip.parse().unwrap(), &list).iter().map(|p| p.1.to_string()).collect::<Vec<_>>();
        assert_eq!(to("192.168.1.5"), ["192.168.1.255"]);
        assert_eq!(to("fe80::5"), ["192.168.1.255", "10.0.255.255"]);
        assert!(to("8.8.8.8").is_empty());
    }

    /// The question once more, with this error and these records.
    fn answer(question: &[u8], error: u8, records: &[(u16, &[u8])]) -> Vec<u8> {
        let mut packet = question.to_vec();
        (packet[2], packet[3], packet[7]) = (0x81, 0x80 | error, records.len() as u8);
        for (kind, data) in records {
            packet.extend([0xc0, 12]);
            packet.extend(kind.to_be_bytes());
            packet.extend([0, 1, 0, 0, 0, 60, 0, data.len() as u8]);
            packet.extend(*data);
        }
        packet
    }

    #[test]
    fn answers_of_dns_servers_are_understood() {
        let asked = question(KNOWN_NAME, Recursion::Wanted);
        assert_eq!((asked[2], question(KNOWN_NAME, Recursion::Without)[2]), (1, 0));
        let heard = |packet: &[u8]| understand(packet, &asked).map(|reply| reply.heard);
        let good = answer(&asked, 0, &[(5, b"\x01a\x00"), (1, &[142, 250, 1, 2])]);
        assert_eq!(heard(&good), Some(Heard::Address([142, 250, 1, 2].into())));
        assert_eq!(heard(&answer(&asked, 0, &[])), Some(Heard::Nothing));
        for (error, said) in [(2, "server failed"), (3, "name not found"), (5, "refused")] {
            let heard = heard(&answer(&asked, error, &[])).unwrap();
            assert!(heard.say("a.b").contains(said) && heard.say("a.b").contains("is alive"));
        }
        // The same record, but as a server to ask instead of an answer.
        let mut others = answer(&asked, 0, &[(2, b"\x01a\x00")]);
        (others[7], others[9]) = (0, 1);
        assert_eq!(heard(&others), Some(Heard::Others));
        let offers = understand(&others, &asked).unwrap();
        assert!(offers.say("a.b", Recursion::Without).contains("It does not look after"));
        (others[2], others[3]) = (0x85, 0);
        let not = understand(&others, &asked).unwrap();
        assert!(not.say("a.b", Recursion::Without).contains("\nIt looks after this domain itself.\n"));
        assert!(!not.say("a.b", Recursion::Wanted).contains("looks after"));
        assert!(offers.say("a.b", Recursion::Wanted).starts_with("Recursive") && not.offers == Some(false));
        assert!(offers.say("a.b", Recursion::Without).contains("\nIt offers recursion") && offers.offers == Some(true));
        assert_eq!(SILENCE.say("a.b", Recursion::Without).lines().count(), 2);
        // Somebody else's answer, and the question itself.
        let mut other = good.clone();
        other[0] ^= 1;
        assert_eq!((heard(&other), heard(&asked), heard(&[])), (None, None, None));
        // Cut off or made to do harm, it never stops the program.
        for end in 12..good.len() {
            assert_eq!(heard(&good[..end]), Some(Heard::Nothing), "{end}");
        }
        for place in 4..good.len() {
            let mut bad = good.clone();
            bad[place] = 0xff;
            heard(&bad);
        }
    }

    #[tokio::test]
    async fn a_dns_server_is_asked_by_udp_and_then_by_tcp() {
        let local: IpAddr = [127, 0, 0, 1].into();
        let server = UdpSocket::bind((local, 0)).await.unwrap();
        let port = server.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut buffer = [0; 512];
            let (count, from) = server.recv_from(&mut buffer).await.unwrap();
            server.send_to(&answer(&buffer[..count], 0, &[(1, &[1, 2, 3, 4])]), from).await.unwrap();
        });
        let ask = async || ask_server(local, port, KNOWN_NAME, Recursion::Wanted, |_| None).await.heard;
        assert_eq!(ask().await, Heard::Address([1, 2, 3, 4].into()));

        let server = TcpListener::bind((local, 0)).await.unwrap();
        let port = server.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut stream, _) = server.accept().await.unwrap();
            let length = stream.read_u16().await.unwrap();
            let mut asked = vec![0; length.into()];
            stream.read_exact(&mut asked).await.unwrap();
            let refused = answer(&asked, 5, &[]);
            stream.write_u16(refused.len() as u16).await.unwrap();
            stream.write_all(&refused).await.unwrap();
        });
        let ask = async || ask_server(local, port, KNOWN_NAME, Recursion::Without, |_| None).await.heard;
        assert_eq!(ask().await, Heard::Error("refused"));
        // Nobody is there any more.
        assert_eq!(ask().await, Heard::Silence);
    }

    #[tokio::test]
    async fn whois_finds_the_registry_and_asks_it() {
        let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = server.local_addr().unwrap().port();
        tokio::spawn(async move {
            for reply in ["% IANA\n\nrefer:        localhost.localdomain\n", "Domain: x\u{1b}[2J\r\n", "% nothing\n"] {
                let (mut stream, _) = server.accept().await.unwrap();
                let mut asked = [0; 64];
                let count = stream.read(&mut asked).await.unwrap();
                assert!(asked[..count].ends_with(b"example.com\r\n"));
                stream.write_all(reply.as_bytes()).await.unwrap();
            }
        });
        // The name that it refers to may not exist on this computer, and then the error names it.
        match whois("example.com", "127.0.0.1", port).await {
            Ok(said) => {
                assert!(said.unwrap().contains("Domain: x"));
                assert_eq!(whois("example.com", "127.0.0.1", port).await.unwrap(), None);
            }
            Err(error) => assert!(error.to_string().contains("localhost.localdomain")),
        }
        for (told, name) in [
            ("refer: whois.nic.ca\n", Some("whois.nic.ca")),
            ("whois:   whois.nic.ca", Some("whois.nic.ca")),
            ("refer: 10.0.0.1", None),
            ("refer: a b.c", None),
            ("refer:", None),
            ("remarks: whois: a.b", None),
        ] {
            assert_eq!(registry(told), name, "{told}");
        }
        assert!(Question::Whois("10.0.0.1".into()).ask(|_| ()).await.is_err());
    }

    /// With a real program of this computer, where there is one.
    #[tokio::test]
    async fn a_program_is_heard_and_stopped() {
        let Some(shell) = (if cfg!(windows) { installed(&["System32\\cmd.exe"]) } else { installed(&["sh"]) }) else {
            return;
        };
        let (flag, line) =
            if cfg!(windows) { ("/c", "echo one& echo two 1>&2") } else { ("-c", "echo one; echo two >&2") };
        let mut times = 0;
        let said = run(shell, &[flag.into(), line.into()], &mut |_: &str| times += 1).await.unwrap();
        assert!(said.contains("one") && said.contains("two") && times > 0, "{said}");
        assert!(run("/nowhere/ping".into(), &[], &mut |_: &str| ()).await.is_err());
    }
}
