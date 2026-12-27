//! Port notation: `22,80,8000-8100` plus a few named sets.

use std::fmt;

use crate::{Error, Proto, Result, invalid, services};

/// Sorted, merged, inclusive port ranges.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PortSet {
    ranges: Vec<(u16, u16)>,
}

impl PortSet {
    pub fn parse(text: &str, proto: Proto) -> Result<Self> {
        let mut ranges = Vec::new();
        for word in text.split([',', ' ', '\n', '\t']).filter(|w| !w.is_empty()) {
            match word.to_ascii_lowercase().as_str() {
                "none" => {}
                "all" => ranges.push((1, 65535)),
                "well-known" => ranges.push((1, 1023)),
                "common" => ranges.extend(services::common(proto).map(|p| (p, p))),
                "web" => ranges.extend([80, 443, 3000, 5000, 8000, 8008, 8080, 8081, 8443, 8888, 9443].map(|p| (p, p))),
                word => ranges.push(parse_range(word)?),
            }
        }
        Ok(Self::from_ranges(ranges))
    }

    pub fn from_ranges(mut ranges: Vec<(u16, u16)>) -> Self {
        ranges.sort_unstable();
        let mut merged: Vec<(u16, u16)> = Vec::new();
        for (start, end) in ranges {
            match merged.last_mut() {
                Some(last) if start <= last.1.saturating_add(1) => last.1 = last.1.max(end),
                _ => merged.push((start, end)),
            }
        }
        Self { ranges: merged }
    }

    pub fn count(&self) -> usize {
        self.ranges.iter().map(|(start, end)| (end - start) as usize + 1).sum()
    }

    pub fn is_empty(&self) -> bool {
        self.ranges.is_empty()
    }

    pub fn iter(&self) -> impl Iterator<Item = u16> + '_ {
        self.ranges.iter().flat_map(|(start, end)| *start..=*end)
    }
}

fn parse_range(word: &str) -> Result<(u16, u16)> {
    let port = |text: &str| -> Result<u16> {
        text.parse().ok().filter(|p| *p != 0).ok_or_else(|| -> Error {
            invalid(format!(
                "\"{word}\" is not a port: use 1 to 65535, a range such as 8000-8100, or common, well-known, web, all"
            ))
        })
    };
    let (start, end) = match word.split_once('-') {
        Some((start, end)) => (port(start)?, port(end)?),
        None => (port(word)?, port(word)?),
    };
    if start > end {
        return Err(invalid(format!("port range \"{word}\" runs backwards")));
    }
    Ok((start, end))
}

impl fmt::Display for PortSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.ranges.is_empty() {
            return f.write_str("none");
        }
        for (index, (start, end)) in self.ranges.iter().enumerate() {
            if index > 0 {
                f.write_str(",")?;
            }
            if start == end {
                write!(f, "{start}")?;
            } else {
                write!(f, "{start}-{end}")?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tcp(text: &str) -> PortSet {
        PortSet::parse(text, Proto::Tcp).unwrap()
    }

    #[test]
    fn merges_and_counts() {
        let set = tcp("443, 80,81-90,85,22");
        assert_eq!(set.to_string(), "22,80-90,443");
        assert_eq!((set.count(), set.iter().count()), (13, 13));
        assert_eq!(tcp("1-65535").count(), 65535);
        assert_eq!(tcp("all"), tcp("1-65535,65535"));
    }

    #[test]
    fn names_depend_on_the_protocol() {
        assert!(tcp("common").iter().any(|p| p == 22));
        assert!(PortSet::parse("common", Proto::Udp).unwrap().iter().all(|p| p != 22));
        assert!(tcp("none").is_empty());
    }

    #[test]
    fn mistakes_are_refused() {
        for text in ["0", "65536", "90-80", "http", "-5", "1-"] {
            assert!(PortSet::parse(text, Proto::Tcp).is_err(), "{text}");
        }
    }
}
