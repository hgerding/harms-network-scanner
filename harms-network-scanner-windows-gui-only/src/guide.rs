//! The user guide, one text for the window, the command line and the file `GUIDE.md`.

pub const GUIDE: &str = include_str!("../GUIDE.md");

/// Title and text of each topic.
pub fn topics() -> impl Iterator<Item = (&'static str, &'static str)> {
    let pages = GUIDE.trim_start_matches("# ").split("\n# ");
    pages.map(|page| {
        page.split_once('\n')
            .map_or((page, ""), |(title, text)| (title.trim_end(), text.trim_end().trim_start_matches(['\r', '\n'])))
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
    use super::*;

    #[test]
    fn topics_are_found_by_a_part_of_their_name() {
        assert!(read("arp").unwrap().contains("--discovery arp"));
        assert!(read("Command").unwrap().starts_with("COMMAND LINE\n"));
        assert!(read("makers").unwrap().contains("IEEE"));
        assert!(read("").unwrap().lines().count() > 15);
        assert_eq!(read("cooking"), None);
    }
}
