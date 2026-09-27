use std::collections::BTreeSet;
use std::fmt;
use std::net::Ipv4Addr;
use std::str::FromStr;

// 1. one interval. Derived Ord is lexicographic — start, then end — which is
//    exactly the order a merge pass needs, so you only ever compare neighbours.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Interval {
    pub start: u32,
    pub end: u32, // inclusive
}

// 2. the set. Your name — but not `Target`: that is D7's persisted entity.
#[derive(Debug)]
pub struct TargetSet(BTreeSet<Interval>);

// 3. FromStr — phase 1's lesson, and this is only its signature.
impl FromStr for TargetSet {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        todo!()
    }
}

// 4 + 5. the two things that read the set.
impl TargetSet {
    pub fn count(&self) -> u128 {
        todo!()
    }

    pub fn addresses(&self) -> impl Iterator<Item = Ipv4Addr> {
        std::iter::empty()
    }
}

// 6. the error. Hand-rolled, so no new dependency.
#[derive(Debug)]
pub enum ParseError {
    // your variants: what can actually go wrong? empty string, bad octet,
    // prefix out of range, more than four octets…
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        todo!()
    }
}

impl std::error::Error for ParseError {} // no required methods, so this is complete

// 7. the tests, named for what each one proves.
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn widening_normalises() {}

    #[test]
    fn bare_host_equals_slash_32() {}

    #[test]
    fn list_deduplicates() {}

    #[test]
    fn slash_23_reaches_the_next_octet() {}
}
