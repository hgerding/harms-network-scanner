//! Target notation: many spellings in, one normalised set of addresses out.
//!
//! A slash denotes *the set of addresses in this block*. Network and broadcast addresses are
//! interpretation, shown when describing a scan, and never change what is scanned.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use crate::{Error, Result, invalid};

/// An inclusive run of addresses in one family. IPv4 values also live in the `u128`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Span {
    pub v6: bool,
    pub start: u128,
    pub end: u128,
}

impl Span {
    pub fn first(&self) -> IpAddr {
        to_ip(self.v6, self.start)
    }

    pub fn last(&self) -> IpAddr {
        to_ip(self.v6, self.end)
    }

    /// Saturates for `::/0`, whose true count is one more than `u128` can hold.
    pub fn count(&self) -> u128 {
        (self.end - self.start).saturating_add(1)
    }
}

fn to_ip(v6: bool, value: u128) -> IpAddr {
    if v6 { IpAddr::V6(Ipv6Addr::from(value)) } else { IpAddr::V4(Ipv4Addr::from(value as u32)) }
}

fn from_ip(ip: IpAddr) -> (bool, u128) {
    match ip {
        IpAddr::V4(ip) => (false, u32::from(ip) as u128),
        IpAddr::V6(ip) => (true, u128::from(ip)),
    }
}

/// What one typed item meant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ItemKind {
    Block {
        span: Span,
        prefix: u8,
    },
    Range(Span),
    /// Needs a DNS lookup before it can be scanned.
    Hostname(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Item {
    pub input: String,
    pub kind: ItemKind,
}

impl Item {
    pub fn span(&self) -> Option<Span> {
        match &self.kind {
            ItemKind::Block { span, .. } | ItemKind::Range(span) => Some(*span),
            ItemKind::Hostname(_) => None,
        }
    }

    pub fn normalised(&self) -> String {
        match &self.kind {
            ItemKind::Block { span, prefix } => format!("{}/{prefix}", span.first()),
            ItemKind::Range(span) => format!("{}-{}", span.first(), span.last()),
            ItemKind::Hostname(name) => name.clone(),
        }
    }

    /// Host addresses by the usual convention: a /30 or wider loses network and broadcast,
    /// a /31 (RFC 3021) and a /32 lose nothing.
    pub fn usable_hosts(&self) -> Option<u128> {
        match &self.kind {
            ItemKind::Block { span, prefix } if !span.v6 && *prefix <= 30 => Some(span.count() - 2),
            _ => self.span().map(|s| s.count()),
        }
    }
}

/// The parsed list, still remembering how each item was typed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TargetSpec {
    pub items: Vec<Item>,
}

impl TargetSpec {
    pub fn addresses(&self) -> TargetSet {
        TargetSet::from_spans(self.items.iter().filter_map(Item::span))
    }

    pub fn hostnames(&self) -> impl Iterator<Item = &str> {
        self.items.iter().filter_map(|item| match &item.kind {
            ItemKind::Hostname(name) => Some(name.as_str()),
            _ => None,
        })
    }

    /// A single address or name. A traceroute, a ping or a DNS lookup is about one, never about a range.
    pub fn is_single(&self) -> bool {
        matches!(&self.items[..], [item] if item.span().is_none_or(|span| span.count() == 1))
    }

    /// A single name with a dot in it, such as example.com. Only those have an owner that WHOIS can tell.
    pub fn is_domain(&self) -> bool {
        let domain = |name: &str| name.trim_end_matches('.').contains('.');
        matches!(&self.items[..], [Item { kind: ItemKind::Hostname(name), .. }] if domain(name))
    }

    /// One spelling per set of targets, used as the identity of a saved target.
    pub fn canonical(&self) -> String {
        let mut parts = self.addresses().describe_spans();
        let mut names: Vec<_> = self.hostnames().map(str::to_ascii_lowercase).collect();
        names.sort();
        names.dedup();
        parts.extend(names);
        parts.join(",")
    }
}

impl FromStr for TargetSpec {
    type Err = Error;

    fn from_str(text: &str) -> Result<Self> {
        let mut items = Vec::new();
        for line in text.lines() {
            let line = line.split('#').next().unwrap_or_default();
            for piece in line.split([',', ';']) {
                let mut words: Vec<String> = Vec::new();
                for word in piece.split_whitespace() {
                    // "a - b" is one range and "a / 24" one block, typed with spaces.
                    let joins = ['-', '/'];
                    match words.last_mut() {
                        Some(last) if word.starts_with(joins) || last.ends_with(joins) => last.push_str(word),
                        _ => words.push(word.to_string()),
                    }
                }
                let mut index = 0;
                while index < words.len() {
                    let word = &words[index];
                    let mask = words.get(index + 1).filter(|next| looks_like_mask(next));
                    match mask {
                        Some(mask) if !word.contains('/') => {
                            let mut item = parse_item(&format!("{word}/{mask}"))?;
                            item.input = format!("{word} {mask}");
                            items.push(item);
                            index += 2;
                        }
                        _ => {
                            items.push(parse_item(word)?);
                            index += 1;
                        }
                    }
                }
            }
        }
        if items.is_empty() {
            return Err(invalid("no targets given; try an address, a range or a block such as 192.168.1.0/24"));
        }
        Ok(Self { items })
    }
}

/// 240.0.0.0 and up is reserved space, so a second word there can only be a netmask.
fn looks_like_mask(word: &str) -> bool {
    word.parse::<Ipv4Addr>().is_ok_and(|ip| ip.octets()[0] >= 240)
}

fn parse_item(input: &str) -> Result<Item> {
    let kind = parse_kind(input)?;
    Ok(Item { input: input.to_string(), kind })
}

fn parse_kind(input: &str) -> Result<ItemKind> {
    if input.contains('%') {
        return Err(invalid(format!("\"{input}\": leave out the %zone and choose the interface instead")));
    }
    if let Some((address, suffix)) = input.split_once('/') {
        let ip = parse_ip(&network(address).0)?;
        return block(ip, parse_prefix(ip, suffix)?);
    }
    if let Ok(ip) = input.parse::<IpAddr>() {
        return block(ip, if ip.is_ipv6() { 128 } else { 32 });
    }
    if input.contains('*') {
        let (base, numbers) = network(input);
        if base.contains('*') || input.split('.').count() != 4 {
            return Err(invalid(format!(
                "\"{input}\": * stands for all numbers at the end, as in 192.168.1.* or 192.168.*.*"
            )));
        }
        return block(parse_ip(&base)?, numbers * 8);
    }
    // Names cannot be all digits, dots and dashes, so "10.0.0.300" is a typo and not a name.
    let has_letters = input.chars().any(|c| c.is_ascii_alphabetic());
    if has_letters && !input.contains(':') {
        return hostname(input);
    }
    if let Some((from, to)) = input.split_once('-') {
        let start = parse_ip(from)?;
        let end = match (start, to.parse::<u8>()) {
            (IpAddr::V4(ip), Ok(last)) => {
                let [a, b, c, _] = ip.octets();
                IpAddr::V4(Ipv4Addr::new(a, b, c, last))
            }
            _ => parse_ip(to)?,
        };
        let ((v6, start), (end_v6, end)) = (from_ip(start), from_ip(end));
        if v6 != end_v6 {
            return Err(invalid(format!("\"{input}\" mixes IPv4 and IPv6")));
        }
        if start > end {
            return Err(invalid(format!("\"{input}\" runs backwards")));
        }
        return Ok(ItemKind::Range(Span { v6, start, end }));
    }
    parse_ip(input).and_then(|ip| block(ip, if ip.is_ipv6() { 128 } else { 32 }))
}

/// Reads "192.168.1.*" and "192.168.1" as 192.168.1.0, and says how many numbers were given.
fn network(text: &str) -> (String, u8) {
    let mut parts: Vec<&str> = text.split('.').collect();
    let given = parts.iter().rposition(|part| *part != "*").map_or(0, |last| last + 1);
    if given == 0 || !(2..=4).contains(&parts.len()) || text.contains(':') {
        return (text.to_string(), 0);
    }
    parts.truncate(given);
    parts.resize(4, "0");
    (parts.join("."), given as u8)
}

fn parse_ip(text: &str) -> Result<IpAddr> {
    text.parse().map_err(|_| {
        let numbers: Vec<_> = text.split('.').collect();
        let network = numbers.len() == 3 || numbers.len() == 4 && numbers[3].is_empty();
        let hint = if text.contains(':') {
            "not a valid IPv6 address"
        } else if network && numbers[..3].iter().all(|n| n.parse::<u8>().is_ok()) {
            let start = numbers[..3].join(".");
            return invalid(format!(
                "\"{text}\" is not complete; for the whole network type {start}.* or {start}.0/24"
            ));
        } else if numbers.len() != 4 {
            "an IPv4 address needs four numbers"
        } else {
            "each number must be 0 to 255, without leading zeros"
        };
        invalid(format!("\"{text}\": {hint}"))
    })
}

fn parse_prefix(ip: IpAddr, text: &str) -> Result<u8> {
    let v6 = ip.is_ipv6();
    if let (false, Ok(mask)) = (v6, text.parse::<Ipv4Addr>()) {
        let bits = u32::from(mask);
        if bits.leading_ones() + bits.trailing_zeros() < 32 {
            return Err(invalid(format!("\"{text}\" is not a usable netmask: its bits have a gap")));
        }
        return Ok(bits.leading_ones() as u8);
    }
    let (limit, usual) = if v6 { (128, 120) } else { (32, 24) };
    if text.is_empty() {
        return Err(invalid(format!("\"{ip}/\" needs a number after the slash, as in {ip}/{usual}")));
    }
    text.parse().ok().filter(|prefix| *prefix <= limit).ok_or_else(|| {
        invalid(format!("\"{ip}/{text}\": the number after the slash must be 0 to {limit}, as in {ip}/{usual}"))
    })
}

fn block(ip: IpAddr, prefix: u8) -> Result<ItemKind> {
    let (v6, value) = from_ip(ip);
    let width = if v6 { 128 } else { 32 };
    let host_bits = width - prefix as u32;
    let host_mask = if host_bits == 128 { u128::MAX } else { (1u128 << host_bits) - 1 };
    let start = value & !host_mask;
    Ok(ItemKind::Block { span: Span { v6, start, end: start | host_mask }, prefix })
}

fn hostname(name: &str) -> Result<ItemKind> {
    let valid = name.len() <= 253
        && name.trim_end_matches('.').split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        });
    if !valid {
        return Err(invalid(format!("\"{name}\" is neither an address nor a valid host name")));
    }
    Ok(ItemKind::Hostname(name.to_string()))
}

/// Sorted spans that never overlap or touch, so counting is a sum.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TargetSet {
    spans: Vec<Span>,
}

impl TargetSet {
    pub fn from_spans(spans: impl IntoIterator<Item = Span>) -> Self {
        let mut sorted: Vec<Span> = spans.into_iter().collect();
        sorted.sort();
        let mut merged: Vec<Span> = Vec::with_capacity(sorted.len());
        for span in sorted {
            match merged.last_mut() {
                Some(last) if last.v6 == span.v6 && span.start <= last.end.saturating_add(1) => {
                    last.end = last.end.max(span.end)
                }
                _ => merged.push(span),
            }
        }
        Self { spans: merged }
    }

    pub fn from_ips(ips: impl IntoIterator<Item = IpAddr>) -> Self {
        Self::from_spans(ips.into_iter().map(|ip| {
            let (v6, value) = from_ip(ip);
            Span { v6, start: value, end: value }
        }))
    }

    pub fn union(&self, other: &Self) -> Self {
        Self::from_spans(self.spans.iter().chain(&other.spans).copied())
    }

    pub fn without(&self, excluded: &Self) -> Self {
        let mut left = Vec::new();
        for span in &self.spans {
            let mut start = span.start;
            let mut used_up = false;
            for cut in excluded.spans.iter().filter(|c| c.v6 == span.v6) {
                if cut.end < start || cut.start > span.end {
                    continue;
                }
                if cut.start > start {
                    left.push(Span { start, end: cut.start - 1, ..*span });
                }
                if cut.end >= span.end {
                    used_up = true;
                    break;
                }
                start = cut.end + 1;
            }
            if !used_up {
                left.push(Span { start, ..*span });
            }
        }
        Self { spans: left }
    }

    pub fn spans(&self) -> &[Span] {
        &self.spans
    }

    pub fn count(&self) -> u128 {
        self.spans.iter().fold(0, |total, span| total.saturating_add(span.count()))
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        let (v6, value) = from_ip(ip);
        self.spans.iter().any(|s| s.v6 == v6 && s.start <= value && value <= s.end)
    }

    pub fn iter(&self) -> impl Iterator<Item = IpAddr> + '_ {
        self.spans.iter().flat_map(|s| (s.start..=s.end).map(|value| to_ip(s.v6, value)))
    }

    /// Each span as a block when it is exactly one, otherwise as a range.
    pub fn describe_spans(&self) -> Vec<String> {
        self.spans
            .iter()
            .map(|span| {
                let width = if span.v6 { 128 } else { 32 };
                if span.start == span.end {
                    return span.first().to_string();
                }
                let size = span.end - span.start;
                let is_block = size & size.wrapping_add(1) == 0 && span.start & size == 0;
                if is_block {
                    format!("{}/{}", span.first(), width - size.count_ones())
                } else {
                    format!("{}-{}", span.first(), span.last())
                }
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec(text: &str) -> TargetSpec {
        text.parse().unwrap_or_else(|e| panic!("{text}: {e}"))
    }

    fn canonical(text: &str) -> (String, u128) {
        let spec = spec(text);
        (spec.canonical(), spec.addresses().count())
    }

    #[test]
    fn every_spelling_of_a_block_is_the_same_block() {
        for text in [
            "10.20.30.0/24",
            "10.20.30.100/24",
            "10.20.30.0 255.255.255.0",
            "10.20.30.1 255.255.255.0",
            "10.20.30.0/255.255.255.0",
            "10.20.30.*",
            "10.20.30.*/24",
            "10.20.30/24",
            "10.20.30.0-255",
            "10.20.30.0 - 10.20.30.255",
            "10.20.30.0 /24",
            "10.20.30.0/ 24",
            "10.20.30.0 / 255.255.255.0",
        ] {
            assert_eq!(canonical(text), ("10.20.30.0/24".into(), 256), "{text}");
        }
    }

    #[test]
    fn a_slash_without_a_size_says_what_is_missing() {
        let error = "192.168.1.0/".parse::<TargetSpec>().unwrap_err().to_string();
        assert!(error.contains("192.168.1.0/24"), "{error}");
        assert_eq!(canonical("10.0.0.1 / 24, 10.0.1.5").1, 257);
        for text in ["192.168.1", "192.168.1."] {
            let error = text.parse::<TargetSpec>().unwrap_err().to_string();
            assert!(error.contains("192.168.1.*"), "{error}");
        }
    }

    #[test]
    fn single_hosts_ranges_and_wide_blocks() {
        assert_eq!(canonical("10.20.30.1"), canonical("10.20.30.1/32"));
        assert_eq!(canonical("10.20.30.1-254").1, 254);
        assert_eq!(canonical("10.10.*.*"), canonical("10.10/16"));
        assert_eq!(canonical("10.10.*.*").1, 65536);
        assert_eq!(canonical("10.20.30.1-10.20.31.1").1, 257);
        assert_eq!(canonical("10.20.30.1/31"), ("10.20.30.0/31".into(), 2));
        let wide = spec("10.0.0.0/23").addresses();
        assert_eq!(wide.count(), 512);
        assert_eq!(wide.spans()[0].last().to_string(), "10.0.1.255");
        assert_eq!(spec("0.0.0.0/0").addresses().count(), 1 << 32);
        assert_eq!(spec("::/0").addresses().count(), u128::MAX);
    }

    #[test]
    fn what_is_about_one_address_or_a_domain() {
        let kinds = |text: &str| (spec(text).is_single(), spec(text).is_domain());
        for one in ["192.168.1.5", "192.168.1.5/32", "fe80::1", "nas", "nas."] {
            assert_eq!(kinds(one), (true, false), "{one}");
        }
        for domain in ["example.com", "www.example.com."] {
            assert_eq!(kinds(domain), (true, true), "{domain}");
        }
        for more in ["192.168.1.0/24", "192.168.1.1-2", "1.1.1.1, 8.8.8.8", "example.com nas"] {
            assert_eq!(kinds(more), (false, false), "{more}");
        }
        assert_eq!((TargetSpec::default().is_single(), TargetSpec::default().is_domain()), (false, false));
    }

    #[test]
    fn overlaps_count_once() {
        assert_eq!(canonical("10.20.30.1,10.20.30.1,10.20.30.0/24").1, 256);
        assert_eq!(canonical("10.0.0.0/24, 10.0.1.0/24").0, "10.0.0.0/23");
        assert_eq!(canonical("10.0.0.5 10.0.0.9\n10.0.0.7 # printer").1, 3);
    }

    #[test]
    fn families_never_merge() {
        assert_eq!(spec("255.255.255.255, ::1:0:0/128").addresses().spans().len(), 2);
        assert_eq!(canonical("2001:db8::1-2001:db8::4").1, 4);
    }

    #[test]
    fn exclusions_cut_holes() {
        let set = spec("10.0.0.0/29").addresses();
        let left = set.without(&spec("10.0.0.0, 10.0.0.3-4, 10.0.0.7").addresses());
        assert_eq!(left.describe_spans(), ["10.0.0.1-10.0.0.2", "10.0.0.5-10.0.0.6"]);
        assert_eq!(set.without(&set).count(), 0);
        assert_eq!(left.iter().count() as u128, left.count());
    }

    #[test]
    fn mistakes_are_refused() {
        for text in [
            "",
            " , ",
            "10.0.0.300",
            "10.0.0",
            "10.0.0.1/33",
            "10.*.*.1",
            "10.10.*",
            "10.0.0.9-3",
            "10.0.0.0/255.0.255.0",
            "10.0.0.1-::1",
            "fe80::1%eth0",
            "bad_name-",
            "https://example.com",
        ] {
            assert!(text.parse::<TargetSpec>().is_err(), "{text:?} was accepted");
        }
    }

    #[test]
    fn names_and_usable_hosts() {
        assert_eq!(spec("nas.local, 10.0.0.1").hostnames().collect::<Vec<_>>(), ["nas.local"]);
        let usable = |text| spec(text).items[0].usable_hosts().unwrap();
        assert_eq!(
            [usable("10.0.0.0/24"), usable("10.0.0.0/30"), usable("10.0.0.0/31"), usable("10.0.0.1")],
            [254, 2, 2, 1]
        );
    }
}
