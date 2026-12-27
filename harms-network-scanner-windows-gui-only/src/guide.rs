//! The user guide, one text for the window, the command line and the file `GUIDE.md`.

#[cfg(any(windows, test))]
use harms_network_scanner_windows_gui_only::Proto;

pub const GUIDE: &str = include_str!("../GUIDE.md");

/// Title and text of each topic.
pub fn topics() -> impl Iterator<Item = (&'static str, &'static str)> {
    let pages = GUIDE.trim_start_matches("# ").split("\n# ");
    pages.map(|page| {
        page.split_once('\n')
            .map_or((page, ""), |(title, text)| (title.trim_end(), text.trim_end().trim_start_matches(['\r', '\n'])))
    })
}

/// The official list of all ports, for what the guide does not name.
#[cfg(any(windows, test))]
pub const PORT_REGISTRY: &str = "https://www.iana.org/assignments/service-names-port-numbers";
#[cfg(windows)]
pub const ABOUT_PAGE: &str = "About this program";
/// The topic of the guide that is about SYN scans.
#[cfg(windows)]
pub const SYN_PAGE: &str = "SYN scan";
#[cfg(any(windows, test))]
pub const PORT_PAGE: &str = "Well-known ports";

/// What a port is for in plain words, from the table in the guide.
#[cfg(any(windows, test))]
pub fn purpose(proto: Proto, port: u16) -> Option<&'static str> {
    let (_, page) = topics().find(|(title, _)| *title == PORT_PAGE)?;
    page.lines().find_map(|line| {
        let (number, rest) = line.trim_start().split_once(' ')?;
        let (kind, text) = rest.trim_start().split_once(' ')?;
        let fits = number.parse() == Ok(port) && (kind == "both" || kind == proto.to_string().to_uppercase());
        fits.then_some(text.trim())
    })
}

/// The list of topics without a name, or the first topic that starts with the name or contains it.
pub fn read(wanted: &str) -> Option<String> {
    let wanted = wanted.trim().to_lowercase();
    if wanted == "all" {
        return Some(GUIDE.to_string());
    }
    if wanted.is_empty() {
        let list: String = topics().map(|(title, _)| format!("  {title}\n")).collect();
        return Some(format!(
            "The guide has these topics:\n\n{list}\nRead one with its name or a part of it, such as:  guide targets\n\
             Everything:  guide all\n"
        ));
    }
    let (title, text) = topics()
        .find(|(title, _)| title.to_lowercase().starts_with(&wanted))
        .or_else(|| topics().find(|(title, _)| title.to_lowercase().contains(&wanted)))?;
    Some(format!("{}\n\n{text}\n", title.to_uppercase()))
}

#[cfg(test)]
mod tests {
    use harms_network_scanner_windows_gui_only::ports::{LISTS, PortSet};
    use harms_network_scanner_windows_gui_only::services;

    use super::*;

    #[test]
    fn topics_are_found_by_a_part_of_their_name() {
        assert!(read("arp").unwrap().contains("--discovery arp"));
        assert!(read("Command").unwrap().starts_with("COMMAND LINE\n"));
        assert!(read("makers").unwrap().contains("IEEE"));
        assert!(read("").unwrap().lines().count() > 15);
        assert_eq!(read("cooking"), None);
    }

    #[test]
    fn every_port_that_can_be_picked_is_explained() {
        assert!(purpose(Proto::Tcp, 22).unwrap().starts_with("SSH"));
        assert!(purpose(Proto::Udp, 22).is_none() && GUIDE.contains(PORT_REGISTRY));
        for proto in [Proto::Tcp, Proto::Udp] {
            let lists = LISTS.iter().filter(|l| !["well-known", "all"].contains(&l.word));
            let listed = lists.flat_map(|l| {
                // Lists without UDP ports of their own use the TCP numbers, which UDP has no names for.
                let text = if proto == Proto::Tcp || l.ports(proto) != l.tcp { l.ports(proto) } else { "none" };
                PortSet::parse(text, proto).unwrap().iter().collect::<Vec<_>>()
            });
            let all = listed.chain(services::common(proto));
            let missing: Vec<u16> = all.filter(|port| purpose(proto, *port).is_none()).collect();
            assert!(missing.is_empty(), "{proto}: {missing:?}");
        }
    }
}
