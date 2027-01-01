//! The languages of the window. Every text is written in English in the program and looked up here just
//! before it is shown. The words are in plain text files, so that anybody can add a language: see
//! languages/README.md. The command line and saved files stay in English.

use std::collections::HashMap;
use std::path::Path;

use dioxus::prelude::*;
use harms_network_scanner_core::Result;

use super::App;
use crate::cli::topics;
pub use crate::words::*;

/// Where people can say how a translation can be better.
pub const FEEDBACK: &str = "https://github.com/hgerding/harms-network-scanner/issues";
/// The topic of the guide that is about languages.
pub const LANGUAGE_PAGE: &str = "LANGUAGES";
/// Stands in a translated guide for the table of ports, which is made from the words.
const PORT_TABLE: &str = "{ports}";
/// The room for the name of a language in the menu.
const NAME_ROOM: usize = 16;

/// The words in use.
pub static WORDS: GlobalSignal<Words> = Signal::global(Words::default);

/// The text in the language of the window, or as it is when there is no translation.
pub fn t(text: impl AsRef<str>) -> String {
    WORDS.read().say(text.as_ref())
}

/// A language to choose, with its own name for itself.
#[derive(Debug, Clone, PartialEq)]
pub struct Language {
    pub code: String,
    pub name: String,
}

#[derive(Debug, Default)]
pub struct Words {
    /// Such as "de", or nothing for English.
    pub code: String,
    unchecked: bool,
    whole: HashMap<String, String>,
    /// The ones with gaps, the most telling ones first.
    gapped: Vec<(Vec<Piece>, Vec<Piece>)>,
    /// The guide: title in the English guide, title and text.
    topics: Pages,
}

/// What stands in the gaps, when the text fits.
fn fit<'a>(pattern: &'a [Piece], text: &'a str) -> Option<HashMap<&'a str, &'a str>> {
    let mut found = HashMap::new();
    let mut rest = text;
    let mut open: Option<&str> = None;
    for (index, piece) in pattern.iter().enumerate() {
        match piece {
            Piece::Gap(name) => open = Some(name),
            Piece::Text(words) => {
                let last = index + 1 == pattern.len();
                let at = match open {
                    None => rest.starts_with(words.as_str()).then_some(0),
                    Some(_) if last => rest.ends_with(words.as_str()).then(|| rest.len() - words.len()),
                    Some(_) => rest.find(words.as_str()),
                }?;
                if let Some(name) = open.take() {
                    // The same gap twice has to hold the same.
                    if at == 0 || found.insert(name, &rest[..at]).is_some_and(|old| old != &rest[..at]) {
                        return None;
                    }
                }
                rest = &rest[at + words.len()..];
            }
        }
    }
    match open {
        Some(_) if rest.is_empty() => None,
        Some(name) => {
            found.insert(name, rest);
            Some(found)
        }
        None => rest.is_empty().then_some(found),
    }
}

impl Words {
    /// The language that comes with the program, with the person's own files on top.
    pub fn load(code: &str, folder: &Path) -> Self {
        let mut words = Self { code: code.to_string(), ..Self::default() };
        if let Some((_, texts, guide)) = READY.iter().find(|ready| ready.0 == code) {
            words.add(texts);
            words.topics = read_guide(guide).0;
        }
        if is_code(code) {
            if let Some(texts) = read_file(&folder.join(format!("{code}.txt"))) {
                words.add(&texts);
            }
            if let Some(guide) = read_file(&folder.join(format!("{code}.guide.txt"))) {
                words.topics.extend(read_guide(&guide).0);
            }
        }
        words
    }

    fn add(&mut self, text: &str) {
        let file = read(text);
        self.unchecked = file.unchecked;
        for (_, english, own) in file.texts {
            let (Some(own), _) = judge(english, own) else { continue };
            if english.contains('{') {
                let english = pieces(english);
                self.gapped.retain(|(old, _)| *old != english);
                self.gapped.push((english, pieces(&own)));
            } else {
                self.whole.insert(english.into(), own);
            }
        }
        let telling = |pattern: &[Piece]| -> usize {
            pattern.iter().map(|p| if let Piece::Text(text) = p { text.len() } else { 0 }).sum()
        };
        self.gapped.sort_by_key(|(english, _)| std::cmp::Reverse(telling(english)));
    }

    pub fn is_english(&self) -> bool {
        self.code.is_empty()
    }

    /// For the page, which wants to know its language.
    pub fn tag(&self) -> &str {
        if is_code(&self.code) { &self.code } else { "en" }
    }

    fn find(&self, text: &str) -> Option<String> {
        if let Some(own) = self.whole.get(text) {
            return Some(own.clone());
        }
        let (own, found) = self.gapped.iter().find_map(|(english, own)| Some((own, fit(english, text)?)))?;
        let filled = own.iter().map(|piece| match piece {
            Piece::Text(text) => text.clone(),
            // A name in capitals stands for words of the program, any other for something to show as it is.
            Piece::Gap(name) => match found.get(name.as_str()) {
                Some(text) if name.chars().all(|c| c.is_ascii_uppercase()) => self.say(text),
                Some(text) => text.to_string(),
                None => String::new(),
            },
        });
        Some(filled.collect())
    }

    fn say(&self, text: &str) -> String {
        if self.whole.is_empty() || text.is_empty() {
            return text.to_string();
        }
        let without_dot = || Some(self.find(text.strip_suffix('.')?)? + ".");
        self.find(text).or_else(without_dot).unwrap_or_else(|| text.to_string())
    }

    /// Title and text of a topic of the guide, by its title in the English one.
    pub fn topic(&self, english: &str) -> Option<&(String, String)> {
        self.topics.get(english)
    }

    /// Puts the table of the English page in its place, with the translated words for each port.
    pub fn with_ports(&self, text: &str, english: &str) -> String {
        if !text.contains(PORT_TABLE) {
            return text.to_string();
        }
        let rows = english.lines().filter_map(|line| {
            let (start, purpose) = port_row(line)?;
            let both = self.say("both");
            // A Chinese letter takes the room of two others.
            let start = start.replace("both", &format!("{both}{}", " ".repeat(4usize.saturating_sub(width(&both)))));
            Some(format!("{start} {}", self.say(purpose)))
        });
        text.replace(PORT_TABLE, &rows.collect::<Vec<_>>().join("\n"))
    }
}

/// A line of the table of ports: number with kind, and what it is for.
fn port_row(line: &str) -> Option<(&str, &str)> {
    // The guide moves the table in, so that it stays a table on a web page.
    let (start, purpose) = line.strip_prefix("    ")?.split_at_checked(10)?;
    let mut words = start.split_whitespace();
    let port = words.next()?.parse::<u16>().is_ok() && matches!(words.next()?, "TCP" | "UDP" | "both");
    (port && !purpose.trim().is_empty()).then_some((start, purpose.trim()))
}

/// English first, then the ones of the program, then what the person added.
pub fn all(folder: &Path) -> Vec<Language> {
    let mut list = vec![Language { code: String::new(), name: "English".into() }];
    list.extend(READY.iter().map(|(code, words, _)| Language { code: (*code).into(), name: read(words).name.into() }));
    for code in own(folder).into_iter().filter(|code| READY.iter().all(|ready| ready.0 != code)) {
        let Some(words) = read_file(&folder.join(format!("{code}.txt"))) else { continue };
        let name = cut(read(&words).name, NAME_ROOM);
        list.push(Language { name: if name.is_empty() { code.clone() } else { name }, code });
    }
    list
}

/// The English guide in the form that translations have.
fn guide_template() -> String {
    let mut text = include_str!("../../languages/guide-steps.txt").trim_end().to_string();
    for topic in topics() {
        let mut lines: Vec<&str> = Vec::new();
        for line in topic.text.lines() {
            let line = if port_row(line).is_some() { PORT_TABLE } else { line };
            if line != PORT_TABLE || lines.last() != Some(&PORT_TABLE) {
                lines.push(line);
            }
        }
        text.push_str(&format!("\n\n\n=== {}\n{}\n\n{}", topic.key, topic.title, lines.join("\n")));
    }
    text + "\n"
}

/// Puts both templates in the folder for language files.
pub fn save_templates(folder: &Path) -> Result<()> {
    std::fs::create_dir_all(folder)?;
    for (name, text) in [(TEMPLATE_FILE, TEMPLATE), (GUIDE_TEMPLATE_FILE, &guide_template())] {
        let path = folder.join(name);
        // Somebody may have translated the template itself instead of a copy.
        if std::fs::read(&path).is_ok_and(|kept| kept != text.as_bytes()) {
            std::fs::rename(&path, folder.join(format!("{name}{OLD}")))?;
        }
        std::fs::write(path, text)?;
    }
    Ok(())
}

/// Stands in the same place on every page. The globe and the languages' own names can be found by
/// somebody who cannot read the rest.
#[component]
pub fn Menu() -> Element {
    let app: App = use_context();
    let now = app.config.read().language.clone();
    rsx! {
        label { class: "language", title: "Language",
            svg {
                view_box: "0 0 24 24",
                fill: "none",
                stroke: "currentColor",
                stroke_width: "1.6",
                circle { cx: "12", cy: "12", r: "9.5" }
                ellipse { cx: "12", cy: "12", rx: "4.2", ry: "9.5" }
                path { d: "M2.5 12h19M4 7h16M4 17h16" }
            }
            select {
                aria_label: "Language",
                onchange: move |e| {
                    let code = e.value();
                    if app.update_config(|c| {
                        c.language = code;
                        Ok(())
                    }) {
                        app.read_languages();
                    }
                },
                for language in app.languages.read().iter() {
                    option { key: "{language.code}", value: "{language.code}", selected: language.code == now, "{language.name}" }
                }
            }
        }
    }
}

const BY_AI: &str =
    "This translation was made by AI and may contain mistakes. Please tell us which words would be better.";

/// Says once for each language that it was translated by AI, in that language and in English. It stays
/// until it is closed and is not in the way.
#[component]
pub fn Note() -> Element {
    let app: App = use_context();
    let (code, unchecked) = {
        let words = WORDS.read();
        (words.code.clone(), words.unchecked)
    };
    if !unchecked || app.config.read().language_notes_closed.split_whitespace().any(|closed| closed == code) {
        return rsx! {};
    }
    rsx! {
        div { class: "note info banner-line", role: "status",
            div {
                p { {t(BY_AI)} }
                p { lang: "en", "{BY_AI}" }
                a { href: FEEDBACK, {t("Suggest better words")} " (Suggest better words)" }
            }
            button {
                aria_label: t("Close"),
                onclick: move |_| {
                    let code = code.clone();
                    app.update_config(|c| {
                        c.language_notes_closed = format!("{} {code}", c.language_notes_closed).trim().to_string();
                        Ok(())
                    });
                },
                "✕"
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;

    fn words(code: &str) -> Words {
        Words::load(code, Path::new("nowhere"))
    }

    fn with(text: &str) -> Words {
        let mut words = Words { code: "xx".into(), ..Words::default() };
        words.add(text);
        words
    }

    #[test]
    fn languages_of_the_program_are_complete() {
        for (code, texts, guide) in READY {
            let file = read(texts);
            assert!(!file.name.is_empty() && width(file.name) <= NAME_ROOM);
            for (line, english, own) in &file.texts {
                assert_eq!(judge(english, own).1, None, "{code}.txt, line {line}");
            }
            let there: HashSet<_> = file.texts.iter().map(|text| text.1).collect();
            assert_eq!(ROOMS.keys().find(|text| !there.contains(*text)), None, "{code}.txt");
            let (guide, wrong) = read_guide(guide);
            assert_eq!(wrong, [], "{code}.guide.txt");
            for topic in topics() {
                assert!(guide.contains_key(&topic.key), "{code}.guide.txt lacks {}", topic.key);
            }
            assert_eq!(guide.len(), topics().len(), "{code}.guide.txt has a page that the guide does not have");
        }
    }

    /// A text that was changed in the program, but not in the template, would silently stay English.
    #[test]
    fn template_and_program_have_the_same_texts() {
        /// These come from a library or from pieces that are too small to look for.
        const PUT_TOGETHER: &[&str] = &[
            "in the port list",
            "notpresent",
            "lowerlayerdown",
            "dormant",
            "Open SSH in",
            "Open Telnet in",
            "concurrency must",
            "timeout must",
            "retries must",
        ];
        let folder = Path::new(env!("CARGO_MANIFEST_DIR"));
        let mut files = vec![folder.join("GUIDE.md")];
        let mut folders = vec![folder.join("src"), folder.join("crates")];
        while let Some(folder) = folders.pop() {
            for entry in std::fs::read_dir(folder).unwrap().flatten() {
                let path = entry.path();
                if path.is_dir() {
                    folders.push(path);
                } else if path.extension().is_some_and(|e| e == "rs") {
                    files.push(path);
                }
            }
        }
        let mut code = String::new();
        for path in &files {
            let text = std::fs::read_to_string(path).unwrap();
            // A backslash at the end of a line joins it with the next.
            let mut parts = text.split("\\\n");
            code.push_str(parts.next().unwrap());
            parts.for_each(|part| code.push_str(part.trim_start()));
            code.push('\n');
        }
        let code = code.replace("\\\"", "\"");
        let mut wrong = Vec::new();
        for text in ROOMS.keys() {
            if PUT_TOGETHER.iter().any(|start| text.starts_with(start)) {
                continue;
            }
            let pieces = pieces(text).into_iter().filter_map(|p| if let Piece::Text(p) = p { Some(p) } else { None });
            for piece in pieces {
                // Some texts are put together at these marks, or have a number in front.
                for part in piece.split([':', ';', ',', '.', '(', ')', '"']) {
                    let part = part.trim_start_matches(|c: char| c.is_ascii_digit() || c == ' ').trim();
                    if !code.contains(part) {
                        wrong.push(format!("the program does not say: {part} (in {text})"));
                    }
                }
            }
        }
        for used in code.split(" t(\"").chain(code.split("{t(\"")).skip(1) {
            let text = used.split("\")").next().unwrap();
            if used.contains("\")") && !text.is_empty() && !text.contains('\n') && !ROOMS.contains_key(text) {
                wrong.push(format!("the template lacks: {text}"));
            }
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }

    #[test]
    fn sentences_are_filled_in() {
        let words = words("de");
        assert_eq!(words.say("Scan"), "Scan");
        assert_eq!(
            words.say("answered ARP only; no MAC: no ARP reply"),
            "hat nur auf ARP geantwortet; keine MAC: keine ARP-Antwort"
        );
        assert_eq!(
            words.say("256 addresses, 20 ports each, at most 5120 probes."),
            "256 Adressen, je 20 Ports, höchstens 5120 Sonden."
        );
        // What the person typed is never translated, and unknown texts stay as they are.
        assert_eq!(words.say("Saved \"Printer\"."), "„Printer“ gespeichert.");
        assert_eq!(words.say("Zorro, 80%"), "Zorro, 80%");
        assert_eq!(words.say("VNC: the first extra screen."), "VNC: der erste zusätzliche Bildschirm.");
        assert_eq!(Words::default().say("Scan"), "Scan");
    }

    #[test]
    fn too_long_is_cut_between_letters() {
        assert_eq!(cut("éééééé", 4), "ééé…");
        assert_eq!(cut("中文中文", 6), "中文…");
        assert_eq!(cut("中文", 0), "…");
        let long = "界".repeat(500);
        let words = with(&format!("= Scan\n{long}\n= Loading…\n{}\n", "é".repeat(64)));
        assert!(width(&words.say("Scan")) <= 8 && words.say("Scan").ends_with('…'));
        assert!(width(&words.say("Loading…")) < 30);
        // A sentence of any length that is too long shows in English.
        let english = "Only plain text";
        assert_eq!(with(&format!("= {english}\n{long}")).say(english), english);
        let sentence = "The settings are cleared.";
        assert_eq!(with(&format!("= {sentence}\n{long}")).say(sentence), sentence);
    }

    #[test]
    fn bad_files_do_no_harm() {
        for bad in [
            "",
            "=",
            "= ",
            "= Scan",
            "= Scan\n= History\n",
            "=Scan\nx",
            "\0\0\0",
            "Language:",
            "{",
            "}{",
            "= {\n{",
            "=== x\n",
            "= {name} \n{name}\n",
            "= Saved to {file}\nx {",
            "= Saved to {file}\n{fil",
            "= Saved to {file}\n}{file}{",
        ] {
            let words = with(bad);
            assert_eq!(words.say("Scan"), "Scan", "{bad}");
            assert_eq!(read_guide(bad).0.len(), 0);
        }
        // Gaps that are missing, invented or repeated leave the English text.
        for own in ["weg", "{other}", "{file} {file} {file}", "{file} {name}", "{FILE}", "{0}", "{file:?}"] {
            assert_eq!(with(&format!("= Saved to {{file}}\n{own}")).say("Saved to a.txt"), "Saved to a.txt", "{own}");
        }
        // Nobody can turn a warning around or add texts of their own.
        assert_eq!(with("= evil\nEvil").say("evil"), "evil");
        // Deep and long input ends.
        let deep = "; no MAC: ".repeat(2000);
        words("fr").say(&deep);
    }

    /// One bad thing leaves out that text and nothing else.
    #[test]
    fn anything_odd_is_left_out() {
        let marks = format!("Ska{}n", "\u{301}".repeat(9));
        for own in [
            "Sk\u{202e}an",
            "Sk\u{200b}an",
            "Sk\u{7}an",
            "Sk\u{0}an",
            "Sk\u{1b}[31man",
            "Sk\tan",
            "Sk\u{85}an",
            "Sk\u{200f}an",
            "Sk\u{ad}an",
            "Sk\u{200d}an",
            "Sk\u{e001}an",
            "Sk\u{fffd}an",
            "Sk\u{e0041}an",
            &marks,
            "<b>x</b>",
            "<script>",
            "</p>",
            "<!--",
            "https://a.b",
            "www.a.b",
            "12",
            "%%%",
            "\u{1f600}",
        ] {
            let text = format!("= Scan\n{own}\n= History\nHistoria\n");
            let words = with(&text);
            assert_eq!((words.say("Scan").as_str(), words.say("History").as_str()), ("Scan", "Historia"), "{own:?}");
            let wrong = examine_words(&text).1;
            assert!(wrong.len() == 1 && wrong[0].0 == 2, "{own:?}");
            let said = wrong[0].1.say();
            assert!(!said.contains(own) && said.chars().all(|c| !hidden(c)));
            // The same in the guide, where it costs the page.
            let (pages, wrong) = read_guide(&format!("=== TARGETS\nCele\n\nx\n{own}\n\n=== PORTS\nPorty\n\nx\n"));
            let harmless =
                own.chars().all(|c| c.is_ascii() && !c.is_control() && !"</.".contains(c)) || own == "\u{1f600}";
            assert_eq!((pages.contains_key("TARGETS"), pages.contains_key("PORTS")), (harmless, true), "{own:?}");
            assert_eq!(wrong.len(), usize::from(!harmless));
        }
        // Persian, Hindi, Arabic, Hebrew, Vietnamese in loose letters, Thai, Ukrainian and Japanese.
        for own in ["می\u{200c}خ", "क्\u{200d}ष", "فحص", "סריקה", "Que\u{302}\u{301}t", "สแกน", "Огляд", "スキャン"]
        {
            assert_eq!(with(&format!("= Scan\n{own}")).say("Scan"), own);
        }
        let twice = "hello\n= Scan\nSkan\nmore\n= Scan\nEvil\n= evil\nEvil\nLanguage: <b>x\n";
        assert!(with(twice).say("Scan") == "Skan" && read(twice).name.is_empty());
        let mut wrong = examine_words(twice).1;
        wrong.sort_by_key(|(line, _)| *line);
        assert_eq!(
            wrong,
            [(1, Wrong::Stray), (4, Wrong::Stray), (6, Wrong::Again), (8, Wrong::Unknown), (9, Wrong::Web)]
        );
        let (pages, wrong) = read_guide("=== TARGETS\nA\n\nx\n=== TARGETS\nB\n\ny\n=== EVIL\nC\n\nz\n");
        assert_eq!((pages.len(), pages["TARGETS"].0.as_str()), (1, "A"));
        assert_eq!(wrong, [(5, Wrong::Again), (9, Wrong::NoPage)]);
    }

    #[test]
    fn files_of_the_person() {
        let folder = std::env::temp_dir().join(format!("harms-languages-{}", std::process::id()));
        std::fs::create_dir_all(&folder).unwrap();
        let write = |name: &str, bytes: &[u8]| std::fs::write(folder.join(name), bytes).unwrap();
        write(
            "pl.txt",
            "\u{feff}Language: Polski\r\nChecked by a person: yes\r\n= Scan\r\nSkan\r\n= Saved to {file}\r\nx\r\n"
                .as_bytes(),
        );
        write("pl.guide.txt", b"=== TARGETS\nCele\n\nTekst\n\n=== PORTS\nPorty\n");
        write("de.txt", "= Scan\nPrüfung\n".as_bytes());
        write("big.txt", &vec![b'x'; MOST_BYTES as usize + 1]);
        write("bad.txt", &[0xc3, 0x28, 0xff]);
        write("a'b.txt", b"= Scan\nx\n");
        std::fs::create_dir_all(folder.join("dir.txt")).unwrap();
        write("es.txt.txt", b"= Scan\nx\n");
        write("it.guide.txt", b"=== TARGETS\nx\n");
        write(TEMPLATE_FILE, b"work");
        save_templates(&folder).unwrap();
        save_templates(&folder).unwrap();
        assert_eq!(std::fs::read(folder.join("template.txt.old")).unwrap(), b"work");

        let names: Vec<_> = all(&folder).into_iter().map(|l| l.name).collect();
        assert_eq!(names, ["English", "Français", "Deutsch", "Nederlands", "中文", "Polski"]);
        let polish = Words::load("pl", &folder);
        assert!(polish.say("Scan") == "Skan" && !polish.unchecked && polish.say("History") == "History");
        assert_eq!(polish.topic("TARGETS").unwrap(), &("Cele".to_string(), "Tekst".to_string()));
        assert!(polish.topic("PORTS").is_none(), "an empty page is the English one");
        // The rest of a language stays when only one word is bettered.
        let german = Words::load("de", &folder);
        assert!(german.say("Scan") == "Prüfung" && german.say("History") == "Verlauf");
        for code in ["big", "bad", "dir", "../pl", "'", "nowhere"] {
            assert_eq!(Words::load(code, &folder).say("Scan"), "Scan");
        }
        assert_eq!(Words { code: "x'; alert(1)//".into(), ..Words::default() }.tag(), "en");
        let report = examine(&folder);
        let polish = report.iter().find(|file| file.name == "pl.txt").unwrap();
        assert!(
            polish.done.as_ref().unwrap().starts_with("1 of ")
                && polish.wrong[0].starts_with("line 6: the words in braces"),
            "{:?}",
            polish.wrong
        );
        assert!(report.iter().find(|file| file.name == "bad.txt").unwrap().wrong[0].starts_with("This file"));
        let unused: Vec<_> = report
            .iter()
            .filter(|file| file.wrong.first().is_some_and(|why| why.starts_with("this ")))
            .map(|file| file.name.as_str())
            .collect();
        assert_eq!(unused, ["a'b.txt", "es.txt.txt", "it.guide.txt"]);
        std::fs::remove_dir_all(&folder).unwrap();
    }

    /// The templates in this repository are the ones that the program saves.
    #[test]
    fn guide_template_is_up_to_date() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("languages").join(GUIDE_TEMPLATE_FILE);
        let kept = std::fs::read_to_string(&path).unwrap_or_default().replace("\r\n", "\n");
        if kept != guide_template() {
            std::fs::write(&path, guide_template()).unwrap();
            panic!("the guide has changed. {} is written anew; run the tests again", path.display());
        }
        let (pages, wrong) = read_guide(&kept);
        assert_eq!(wrong, []);
        assert!(pages.len() == topics().len() && pages["WELL-KNOWN PORTS"].1.contains(PORT_TABLE));
    }
}
