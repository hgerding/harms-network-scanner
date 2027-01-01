//! The certificate that a port shows, with what is wrong with it. It is only read and nothing is ever sent over
//! the connection after it, so a bad certificate is shown like any other. The first messages of TLS up to 1.2
//! are not encrypted, which is why no library is needed, and why old devices work that browsers refuse.

use std::io;
use std::net::IpAddr;
use std::time::Duration;

use chrono::{DateTime, NaiveDateTime, TimeDelta, Utc};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::timeout;

use crate::net::Route;
use crate::probe::{clean, connect::connect};
use crate::{Result, invalid};

const LIMIT: Duration = Duration::from_secs(8);
/// More than any list of certificates needs.
const MOST_BYTES: usize = 300_000;
const SOON: TimeDelta = TimeDelta::days(30);
const REMOTE_DESKTOP: u16 = 3389;

/// All texts come from the device.
#[derive(Debug, Clone, PartialEq)]
pub struct Certificate {
    pub subject: String,
    pub issuer: String,
    pub from: DateTime<Utc>,
    pub until: DateTime<Utc>,
    /// The names and addresses that it is for.
    pub names: Vec<String>,
    pub key: String,
    pub signature: String,
    pub serial: String,
    /// The certificates that came along, which say who stands behind the issuer.
    pub chain: Vec<String>,
    self_signed: bool,
    weak: bool,
}

/// Reads the certificate of this port. A name decides which one a server with more websites shows.
pub async fn read(ip: IpAddr, port: u16, name: &str) -> Result<Certificate> {
    let zone = crate::ways::zone;
    let scope = if matches!(ip, IpAddr::V6(v6) if v6.is_unicast_link_local()) { zone(ip) } else { None };
    let list = if scope.is_some() { crate::net::interfaces() } else { Vec::new() };
    let route = Route { interface: list.into_iter().find(|i| Some(i.index) == scope) };
    let talking = async {
        let mut stream = connect(ip, port, &route, LIMIT).await?;
        if port == REMOTE_DESKTOP {
            // Asks for TLS in the language of Remote Desktop first.
            stream.write_all(&[3, 0, 0, 19, 14, 0xe0, 0, 0, 0, 0, 0, 1, 0, 8, 0, 3, 0, 0, 0]).await?;
            let mut head = [0; 4];
            stream.read_exact(&mut head).await?;
            let length = u16::from_be_bytes([head[2], head[3]]);
            let mut rest = vec![0; usize::from(length.clamp(4, 512)) - 4];
            stream.read_exact(&mut rest).await?;
        }
        stream.write_all(&hello(name)).await?;
        let mut heard = Vec::new();
        loop {
            match certificates(&heard) {
                Heard::More if heard.len() < MOST_BYTES => {}
                Heard::More => return io::Result::Ok(Heard::Other),
                done => return Ok(done),
            }
            if stream.read_buf(&mut heard).await? == 0 {
                return Ok(Heard::Other);
            }
        }
    };
    match timeout(LIMIT, talking).await {
        Ok(Ok(Heard::List(list))) => understood(&list).ok_or_else(|| invalid("the certificate could not be read")),
        Ok(Ok(Heard::OnlyNew)) => {
            Err(invalid("this port only speaks TLS 1.3, which hides its certificate from this program"))
        }
        Ok(Ok(_)) => Err(invalid(NONE)),
        Ok(Err(error)) if error.kind() == io::ErrorKind::ConnectionRefused => Err(invalid("the port is closed now")),
        // Hanging up is how many services answer to something that they do not know.
        Ok(Err(error)) if matches!(error.kind(), io::ErrorKind::ConnectionReset | io::ErrorKind::UnexpectedEof) => {
            Err(invalid(NONE))
        }
        Ok(Err(error)) if error.kind() != io::ErrorKind::TimedOut => Err(error.into()),
        _ => Err(invalid("no certificate came back in time")),
    }
}

const NONE: &str = "this port shows no certificate, so it probably does not use TLS";

impl Certificate {
    /// What a browser would complain about, in the program's own words, the worst first. Whether the issuer is
    /// one that computers trust is not known here.
    pub fn problems(&self, ip: IpAddr, name: &str, now: DateTime<Utc>) -> Vec<String> {
        let mut list = Vec::new();
        let days = |time: TimeDelta| match time.num_days() {
            1 => "1 day".to_string(),
            days => format!("{days} days"),
        };
        if now > self.until {
            list.push(format!("It expired {} ago.", days(now - self.until)));
        } else if now < self.from {
            list.push("It is not valid yet. Check the clock of the device, too.".into());
        } else if self.until - now < SOON {
            list.push(format!("It expires in {}.", days(self.until - now)));
        }
        if self.self_signed {
            list.push("It is self-signed: the device made it itself, so nobody else vouches for it.".into());
        }
        if self.names.is_empty() {
            list.push("It has no alternative names, and browsers want those.".into());
        } else if !self.fits(&ip.to_string()) && !self.fits(name) {
            list.push(match name {
                "" => format!("It is not made out to {ip}."),
                _ => format!("It is not made out to {ip} or {name}."),
            });
        }
        if self.weak {
            list.push("Its key or its signature is too weak for today.".into());
        }
        list
    }

    fn fits(&self, name: &str) -> bool {
        let name = name.trim_end_matches('.').to_ascii_lowercase();
        !name.is_empty()
            && self.names.iter().any(|known| {
                let known = known.to_ascii_lowercase();
                // A star stands for one part, and only at the start.
                let star = known.strip_prefix("*.").zip(name.split_once('.')).is_some_and(|(k, (_, n))| k == n);
                known == name || star && name.parse::<IpAddr>().is_err()
            })
    }
}

/// The first message, without TLS 1.3, and with old methods that only matter for what comes after.
fn hello(name: &str) -> Vec<u8> {
    const METHODS: &[u16] = &[
        0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc009, 0xc013, 0xc00a, 0xc014, 0xc023, 0xc027, 0xc024, 0xc028,
        0x009e, 0x009f, 0x0033, 0x0039, 0x0067, 0x006b, 0x009c, 0x009d, 0x002f, 0x0035, 0x003c, 0x003d, 0xc008, 0xc012,
        0x0016, 0x000a, 0x0005, 0x0004, 0x00ff,
    ];
    fn sized(data: &[u8]) -> Vec<u8> {
        [&(data.len() as u16).to_be_bytes()[..], data].concat()
    }
    fn words(list: &[u16]) -> Vec<u8> {
        sized(&list.iter().flat_map(|word| word.to_be_bytes()).collect::<Vec<_>>())
    }
    let mut extensions = Vec::new();
    let mut add = |kind: u16, data: &[u8]| {
        extensions.extend(kind.to_be_bytes());
        extensions.extend(sized(data));
    };
    let plain = name.trim_end_matches('.');
    let known = plain.parse::<crate::target::TargetSpec>().is_ok_and(|target| target.hostnames().eq([plain]));
    if known {
        add(0, &sized(&[&[0][..], &sized(plain.as_bytes())].concat()));
    }
    add(10, &words(&[29, 23, 24, 25]));
    add(11, &[1, 0]);
    add(
        13,
        &words(&[
            0x0403, 0x0503, 0x0603, 0x0807, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0203, 0x0201, 0x0402,
        ]),
    );
    let mut body = vec![3, 3];
    // Nothing is kept secret with it, so the clock will do.
    let number = Utc::now().timestamp_nanos_opt().unwrap_or_default().to_be_bytes();
    (0..4).for_each(|_| body.extend(number));
    body.push(0);
    body.extend(words(METHODS));
    body.extend([1, 0]);
    body.extend(sized(&extensions));
    let message = [&[1, 0][..], &sized(&body)].concat();
    [&[22, 3, 1][..], &sized(&message)].concat()
}

#[derive(Debug, PartialEq)]
enum Heard {
    More,
    List(Vec<Vec<u8>>),
    OnlyNew,
    /// Something else than a certificate.
    Other,
}

/// Looks through what came so far for the message with the certificates.
fn certificates(heard: &[u8]) -> Heard {
    let (mut rest, mut messages) = (heard, Vec::new());
    while rest.len() >= 5 {
        let length = usize::from(u16::from_be_bytes([rest[3], rest[4]]));
        if rest[1] != 3 || !matches!(rest[0], 21 | 22) {
            return Heard::Other;
        }
        let Some(data) = rest.get(5..5 + length) else { break };
        if rest[0] == 21 {
            // The second number 70 means that the version does not suit it.
            return if data.get(1) == Some(&70) { Heard::OnlyNew } else { Heard::Other };
        }
        messages.extend_from_slice(data);
        rest = &rest[5 + length..];
    }
    if rest.len() < 5 && rest.first().is_some_and(|kind| !matches!(kind, 21 | 22)) {
        return Heard::Other;
    }
    let mut rest = &messages[..];
    while let Some((kind, body)) = rest.split_first().and_then(|(kind, after)| Some((*kind, part(&mut &*after)?))) {
        rest = &rest[4 + body.len()..];
        if kind != 11 {
            continue;
        }
        let mut list = Vec::new();
        let mut inside = body;
        let Some(mut all) = part(&mut inside) else { return Heard::Other };
        while let Some(one) = part(&mut all) {
            list.push(one.to_vec());
        }
        return if list.is_empty() { Heard::Other } else { Heard::List(list) };
    }
    Heard::More
}

/// Data with its length in three bytes before it.
fn part<'a>(from: &mut &'a [u8]) -> Option<&'a [u8]> {
    let length = u32::from_be_bytes([0, *from.first()?, *from.get(1)?, *from.get(2)?]) as usize;
    let data = from.get(3..3 + length)?;
    *from = &from[3 + length..];
    Some(data)
}

/// Takes the next value: its kind, what is in it, and all of it.
fn value<'a>(from: &mut &'a [u8]) -> Option<(u8, &'a [u8], &'a [u8])> {
    let all = *from;
    let (kind, first) = (*all.first()?, usize::from(*all.get(1)?));
    let (start, length) = if first < 0x80 {
        (2, first)
    } else {
        let count = first & 0x7f;
        if !(1..=3).contains(&count) {
            return None;
        }
        (2 + count, all.get(2..2 + count)?.iter().fold(0, |sum, byte| sum << 8 | usize::from(*byte)))
    };
    let inside = all.get(start..start + length)?;
    *from = &all[start + length..];
    Some((kind, inside, &all[..start + length]))
}

/// The next value, when it is of this kind.
fn only<'a>(from: &mut &'a [u8], kind: u8) -> Option<&'a [u8]> {
    value(from).filter(|found| found.0 == kind).map(|found| found.1)
}

const SEQUENCE: u8 = 0x30;
const SET: u8 = 0x31;
const OBJECT: u8 = 0x06;

fn understood(list: &[Vec<u8>]) -> Option<Certificate> {
    let mut certificate = one(list.first()?)?;
    certificate.chain = list[1..].iter().filter_map(|more| Some(one(more)?.subject)).take(10).collect();
    Some(certificate)
}

fn one(mut bytes: &[u8]) -> Option<Certificate> {
    let mut whole = only(&mut bytes, SEQUENCE)?;
    let mut body = only(&mut whole, SEQUENCE)?;
    if body.first() == Some(&0xa0) {
        value(&mut body)?;
    }
    let serial = only(&mut body, 2)?;
    let (signature, weak_signature) = signature(only(&mut only(&mut body, SEQUENCE)?, OBJECT)?);
    let (_, issuer, whole_issuer) = value(&mut body)?;
    let mut times = only(&mut body, SEQUENCE)?;
    let (from, until) = (time(&mut times)?, time(&mut times)?);
    let (_, subject, whole_subject) = value(&mut body)?;
    let (key, weak_key) = key(only(&mut body, SEQUENCE)?)?;
    let mut names = Vec::new();
    while let Some((kind, mut inside, _)) = value(&mut body) {
        if kind == 0xa3 {
            names = alternative_names(only(&mut inside, SEQUENCE)?);
        }
    }
    let serial = serial.iter().take(32).map(|byte| format!("{byte:02x}")).collect::<Vec<_>>().join(":");
    Some(Certificate {
        subject: name(subject),
        issuer: name(issuer),
        from,
        until,
        names,
        key,
        signature,
        serial,
        chain: Vec::new(),
        self_signed: whole_issuer == whole_subject,
        weak: weak_signature || weak_key,
    })
}

/// Such as "CN=nas, O=Example".
fn name(mut from: &[u8]) -> String {
    let mut parts = Vec::new();
    while let Some(mut set) = only(&mut from, SET) {
        while let Some(mut pair) = only(&mut set, SEQUENCE) {
            let Some(what) = only(&mut pair, OBJECT) else { break };
            let Some((kind, text, _)) = value(&mut pair) else { break };
            let what = match what {
                [0x55, 4, 3] => "CN",
                [0x55, 4, 6] => "C",
                [0x55, 4, 7] => "L",
                [0x55, 4, 8] => "ST",
                [0x55, 4, 10] => "O",
                [0x55, 4, 11] => "OU",
                [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 9, 1] => "email",
                _ => continue,
            };
            let text = match kind {
                // Two bytes for each letter.
                0x1e => {
                    let letters: Vec<u16> =
                        text.as_chunks::<2>().0.iter().map(|two| u16::from_be_bytes(*two)).collect();
                    String::from_utf16_lossy(&letters)
                }
                // Old certificates have one byte for each.
                _ => std::str::from_utf8(text).map_or_else(|_| text.iter().map(|b| *b as char).collect(), String::from),
            };
            if let Some(text) = clean(text.as_bytes()) {
                parts.push((what == "CN", format!("{what}={text}")));
            }
        }
    }
    // The name people look for comes first.
    parts.sort_by_key(|(common, _)| !common);
    parts.into_iter().map(|(_, text)| text).collect::<Vec<_>>().join(", ")
}

fn time(from: &mut &[u8]) -> Option<DateTime<Utc>> {
    let (kind, text, _) = value(from)?;
    let text = std::str::from_utf8(text).ok()?.strip_suffix('Z')?;
    let text = match kind {
        // Two numbers for the year, where 50 and up mean the century before.
        0x17 => format!("{}{text}", if text.get(..2)?.parse::<u8>().ok()? < 50 { "20" } else { "19" }),
        0x18 => text.to_string(),
        _ => return None,
    };
    let form = if text.len() == 12 { "%Y%m%d%H%M" } else { "%Y%m%d%H%M%S" };
    Some(NaiveDateTime::parse_from_str(&text, form).ok()?.and_utc())
}

fn key(mut from: &[u8]) -> Option<(String, bool)> {
    let mut kind = only(&mut from, SEQUENCE)?;
    let what = only(&mut kind, OBJECT)?;
    Some(match what {
        [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 1 | 10] => {
            // The first byte says how many bits at the end do not count.
            let mut inside = only(&mut from, 3)?.get(1..)?;
            let number = only(&mut only(&mut inside, SEQUENCE)?, 2)?;
            let start = number.iter().position(|byte| *byte != 0)?;
            let bits = (number.len() - start) * 8 - number[start].leading_zeros() as usize;
            (format!("RSA, {bits} bits"), bits < 2048)
        }
        [0x2a, 0x86, 0x48, 0xce, 0x3d, 2, 1] => match only(&mut kind, OBJECT).unwrap_or_default() {
            [0x2a, 0x86, 0x48, 0xce, 0x3d, 3, 1, 7] => ("ECDSA, P-256".into(), false),
            [0x2b, 0x81, 4, 0, 0x22] => ("ECDSA, P-384".into(), false),
            [0x2b, 0x81, 4, 0, 0x23] => ("ECDSA, P-521".into(), false),
            _ => ("ECDSA".into(), false),
        },
        [0x2b, 0x65, 0x70] => ("Ed25519".into(), false),
        _ => (String::new(), false),
    })
}

/// In words, and whether it can be forged.
fn signature(kind: &[u8]) -> (String, bool) {
    let (name, weak) = match kind {
        [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, last] => match last {
            2..=4 => ("RSA with MD5", true),
            5 => ("RSA with SHA-1", true),
            10 => ("RSA-PSS", false),
            11 => ("RSA with SHA-256", false),
            12 => ("RSA with SHA-384", false),
            13 => ("RSA with SHA-512", false),
            _ => ("", false),
        },
        [0x2a, 0x86, 0x48, 0xce, 0x3d, 4, 1] => ("ECDSA with SHA-1", true),
        [0x2a, 0x86, 0x48, 0xce, 0x3d, 4, 3, 2] => ("ECDSA with SHA-256", false),
        [0x2a, 0x86, 0x48, 0xce, 0x3d, 4, 3, 3] => ("ECDSA with SHA-384", false),
        [0x2a, 0x86, 0x48, 0xce, 0x3d, 4, 3, 4] => ("ECDSA with SHA-512", false),
        [0x2b, 0x65, 0x70] => ("Ed25519", false),
        _ => ("", false),
    };
    (name.into(), weak)
}

fn alternative_names(mut extensions: &[u8]) -> Vec<String> {
    /// Some certificates are for hundreds of websites.
    const MOST: usize = 500;
    let mut list = Vec::new();
    while let Some(mut extension) = only(&mut extensions, SEQUENCE) {
        if only(&mut extension, OBJECT) != Some(&[0x55, 0x1d, 0x11]) {
            continue;
        }
        // Whether it is a critical one may stand in between.
        while let Some((kind, mut inside, _)) = value(&mut extension) {
            let Some(mut names) = (kind == 4).then(|| only(&mut inside, SEQUENCE)).flatten() else { continue };
            while let Some((kind, name, _)) = value(&mut names).filter(|_| list.len() < MOST) {
                let text = match (kind, name.len()) {
                    (0x87, 4) => <[u8; 4]>::try_from(name).ok().map(|ip| IpAddr::from(ip).to_string()),
                    (0x87, 16) => <[u8; 16]>::try_from(name).ok().map(|ip| IpAddr::from(ip).to_string()),
                    (0x81 | 0x82 | 0x86, _) => clean(name),
                    _ => None,
                };
                list.extend(text);
            }
        }
    }
    list
}

#[cfg(test)]
mod tests {
    use tokio::net::TcpListener;

    use super::*;

    /// From a made-up authority, for *.example.com, nas.lan, 127.0.0.5, fd00::5 and a@b.c.
    const SIGNED: &[u8] = include_bytes!("../tests/certificates/signed.der");
    /// Self-signed, RSA with 1024 bits and SHA-1, without other names.
    const OLD: &[u8] = include_bytes!("../tests/certificates/old.der");

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    #[test]
    fn a_certificate_is_read_and_judged() {
        let good = one(SIGNED).unwrap();
        assert_eq!(good.names, ["*.example.com", "nas.lan", "127.0.0.5", "fd00::5", "a@b.c"]);
        assert_eq!((good.subject.as_str(), good.issuer.as_str()), ("CN=www.example.com, O=Café", "CN=Test CA, O=Test"));
        assert_eq!((good.key.as_str(), good.signature.as_str()), ("RSA, 2048 bits", "ECDSA with SHA-256"));
        assert_eq!(good.until - good.from, TimeDelta::days(365));
        let early = good.from + TimeDelta::days(1);
        let problems = |address: &str, name: &str, now| good.problems(ip(address), name, now).join(" ");
        for (address, name) in
            [("127.0.0.5", ""), ("fd00::5", ""), ("10.0.0.1", "WWW.example.com."), ("10.0.0.1", "nas.lan")]
        {
            assert_eq!(problems(address, name, early), "");
        }
        assert_eq!(problems("10.0.0.1", "", early), "It is not made out to 10.0.0.1.");
        for name in ["a.b.example.com", "example.com", "nas"] {
            assert_eq!(problems("10.0.0.1", name, early), format!("It is not made out to 10.0.0.1 or {name}."));
        }
        let left = |days| problems("127.0.0.5", "", good.until - TimeDelta::days(days) + TimeDelta::hours(-1));
        assert_eq!(
            (left(10), left(1), left(40)),
            ("It expires in 10 days.".into(), "It expires in 1 day.".into(), "".into())
        );
        assert_eq!(left(-3), "It expired 2 days ago.");
        assert!(problems("127.0.0.5", "", good.from - TimeDelta::days(1)).contains("not valid yet"));

        let old = one(OLD).unwrap();
        assert_eq!((old.subject.as_str(), old.key.as_str()), ("CN=nas, C=CA, O=Example Ltd", "RSA, 1024 bits"));
        let problems = old.problems(ip("10.0.0.1"), "", old.from + TimeDelta::hours(1));
        for (found, part) in problems.iter().zip(["expires in 9 days", "self-signed", "no alternative", "too weak"]) {
            assert!(found.contains(part), "{found}");
        }
        assert_eq!(problems.len(), 4);
    }

    #[test]
    fn a_broken_certificate_stops_nothing() {
        for good in [SIGNED, OLD] {
            for end in 0..good.len() {
                assert_eq!(one(&good[..end]), None);
            }
            for place in 0..good.len() {
                for byte in [0, 0x7f, 0x80, 0x84, 0xff] {
                    let mut bad = good.to_vec();
                    bad[place] = byte;
                    let _ = one(&bad).map(|read| read.problems(ip("10.0.0.1"), "x", Utc::now()));
                }
            }
        }
        // A name that wants to be more than text.
        let bad = name(&[&[0x31, 17, 0x30, 15, 6, 3, 0x55, 4, 3, 0x0c, 8][..], b"a\x1b[2J\nb\0"].concat());
        assert_eq!(bad, "CN=a [2J b");
    }

    fn packed(kind: u8, data: &[u8]) -> Vec<u8> {
        [&[kind, 3, 3][..], &(data.len() as u16).to_be_bytes(), data].concat()
    }

    fn with_length(data: &[u8]) -> Vec<u8> {
        [&(data.len() as u32).to_be_bytes()[1..], data].concat()
    }

    #[test]
    fn the_answer_of_a_server_is_taken_apart() {
        let list = with_length(&[with_length(SIGNED), with_length(OLD)].concat());
        let messages = [&[2, 0, 0, 3, 1, 2, 3, 11][..], &with_length(&list)].concat();
        // In pieces that do not end where the messages do.
        let whole: Vec<u8> = messages.chunks(500).flat_map(|piece| packed(22, piece)).collect();
        assert_eq!(certificates(&whole), Heard::List(vec![SIGNED.to_vec(), OLD.to_vec()]));
        for end in (0..whole.len()).step_by(7) {
            assert_eq!(certificates(&whole[..end]), Heard::More, "{end}");
        }
        assert_eq!(certificates(&packed(21, &[2, 70])), Heard::OnlyNew);
        for other in [
            &b"HTTP/1.1 400 Bad Request"[..],
            b"SSH-2.0-x",
            b"2",
            &packed(21, &[2, 40]),
            &packed(22, &[11, 0, 0, 3, 0, 0, 0]),
        ] {
            assert_eq!(certificates(other), Heard::Other);
        }
    }

    #[tokio::test]
    async fn a_port_without_tls_says_so() {
        let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = server.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut stream, _) = server.accept().await.unwrap();
            let mut asked = [0; 9];
            stream.read_exact(&mut asked).await.unwrap();
            assert_eq!(asked[..3], [22, 3, 1]);
            stream.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n").await.unwrap();
        });
        let said = read(ip("127.0.0.1"), port, "nas.lan").await.unwrap_err().to_string();
        assert!(said.contains("does not use TLS"), "{said}");
        assert!(read(ip("127.0.0.1"), port, "").await.unwrap_err().to_string().contains("closed now"));
        let (with, without) = (hello("nas.lan"), hello("a b"));
        assert!(with.windows(7).any(|part| part == b"nas.lan") && without.len() < with.len());
        assert_eq!(usize::from(u16::from_be_bytes([with[3], with[4]])) + 5, with.len());
    }
}
