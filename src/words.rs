//! Reads the files with translations, which anybody can write. Only what is known to be good is used: a text
//! or a page of the guide that has anything odd in it is left out, and the English one shows. The window shows
//! what is left as plain text.

use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use harms_network_scanner_core::check::text_of;

use crate::cli::topics;

/// Every text of the window, without a translation.
pub const TEMPLATE: &str = include_str!("../languages/template.txt");
/// The languages that come with the program: code, words and guide.
pub const READY: &[(&str, &str, &str)] = &[
    ("fr", include_str!("../languages/fr.txt"), include_str!("../languages/fr.guide.txt")),
    ("de", include_str!("../languages/de.txt"), include_str!("../languages/de.guide.txt")),
    ("nl", include_str!("../languages/nl.txt"), include_str!("../languages/nl.guide.txt")),
    ("zh-Hans", include_str!("../languages/zh-Hans.txt"), include_str!("../languages/zh-Hans.guide.txt")),
];
pub const TEMPLATE_FILE: &str = "template.txt";
pub const GUIDE_TEMPLATE_FILE: &str = "template.guide.txt";
/// What a template is called when a newer one takes its place.
pub const OLD: &str = ".old";

/// No file with a language comes near this, so a bigger one is a mistake or worse.
pub const MOST_BYTES: u64 = 1_000_000;
pub const MOST_LANGUAGES: usize = 50;
/// The title of a page of the guide also stands in a list.
pub const MOST_TITLE: usize = 80;

/// Every text of the window with the room that it has. Only these can be translated, whatever a file says.
pub static ROOMS: LazyLock<HashMap<&'static str, Room>> = LazyLock::new(|| {
    let mut rooms = HashMap::new();
    let mut fixed = None;
    for line in TEMPLATE.lines() {
        if let Some(limit) = line.strip_prefix("# At most ").and_then(|rest| rest.strip_suffix(" letters.")) {
            fixed = limit.parse().ok();
        } else if let Some(text) = line.strip_prefix("= ").map(str::trim) {
            let room = fixed.take().map_or(Room::Loose(width(text) * 3 + 40), Room::Fixed);
            rooms.insert(text, room);
        }
    }
    rooms
});

/// In letters, of which a Chinese one counts as two.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Room {
    /// A menu, a button or a heading. The rest is cut off.
    Fixed(usize),
    /// A sentence. It may wrap, and what is longer than this is no translation.
    Loose(usize),
}

/// A piece of a text with gaps, such as `{ip} is not up`.
#[derive(Debug, Clone, PartialEq)]
pub enum Piece {
    Text(String),
    Gap(String),
}

/// A file with words.
#[derive(Default)]
#[cfg_attr(not(feature = "gui"), allow(dead_code))]
pub struct File<'a> {
    pub name: &'a str,
    /// Nobody who speaks the language has read it yet.
    pub unchecked: bool,
    /// The number of the line, the English text and its translation.
    pub texts: Vec<(usize, &'a str, &'a str)>,
    /// Lines that are left out for another reason than their translation.
    pub wrong: Lines,
}

pub fn letter_width(letter: char) -> usize {
    if letter > '\u{2e7f}' { 2 } else { 1 }
}

pub fn width(text: &str) -> usize {
    text.chars().map(letter_width).sum()
}

/// Never cuts inside a letter.
pub fn cut(text: &str, room: usize) -> String {
    if width(text) <= room {
        return text.to_string();
    }
    let mut left = room.saturating_sub(1);
    let fits = text.chars().take_while(|c| {
        let fits = letter_width(*c) <= left;
        left = left.saturating_sub(letter_width(*c));
        fits
    });
    fits.collect::<String>().trim_end().to_string() + "…"
}

/// What nobody can see, what turns the direction of other text around, and what has no meaning of its own.
pub fn hidden(c: char) -> bool {
    c.is_control()
        || matches!(c,
            '\u{ad}' | '\u{34f}' | '\u{61c}' | '\u{115f}' | '\u{1160}' | '\u{17b4}' | '\u{17b5}'
            | '\u{180b}'..='\u{180f}' | '\u{200b}' | '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}' | '\u{e000}'..='\u{f8ff}' | '\u{fdd0}'..='\u{fdef}'
            | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}' | '\u{fff0}'..='\u{ffff}' | '\u{e0000}'..)
}

/// These join letters or keep them apart.
pub fn joins(c: char) -> bool {
    matches!(c, '\u{200c}' | '\u{200d}')
}

/// For names of files, which are shown whatever is in them.
pub fn visible(text: &str) -> String {
    text.chars().filter(|c| !hidden(*c) && !joins(*c)).collect()
}

/// The first character that has no place in a translation. Persian and Hindi need the ones that join, right
/// after a letter of such a script, and some languages need two or three marks on a letter, but not a tower.
pub fn odd(text: &str) -> Option<char> {
    let (mut before, mut marks) = (' ', 0);
    text.chars().find(|&c| {
        let mark = matches!(c, '\u{300}'..='\u{36f}' | '\u{1ab0}'..='\u{1aff}' | '\u{1dc0}'..='\u{1dff}'
            | '\u{20d0}'..='\u{20ff}' | '\u{fe20}'..='\u{fe2f}');
        marks = if mark { marks + 1 } else { 0 };
        let needed = matches!(before, '\u{600}'..='\u{1fff}' | '\u{a800}'..='\u{abff}');
        before = c;
        hidden(c) || joins(c) && !needed || marks > 3
    })
}

/// Why a translation is not used, or not whole.
#[derive(Debug, PartialEq)]
pub enum Wrong {
    /// Not a text, or not a page, of this program.
    Unknown,
    NoPage,
    /// The same text or page came before.
    Again,
    /// A line without an English text above it.
    Stray,
    Odd(char),
    Web,
    NoWords,
    Gaps,
    Cut(usize),
    TooLong,
}

impl Wrong {
    /// Never shows the text itself, which may be made to mislead.
    pub fn say(&self) -> String {
        match self {
            Self::Unknown => "the English text above it is not one of this program's.".into(),
            Self::NoPage => "the English guide has no page with this name.".into(),
            Self::Again => "this was translated above already, so it is left out here.".into(),
            Self::Stray => "there is no English text above this line, so it is left out.".into(),
            Self::Odd(c) => {
                format!("a control character or a hidden one (U+{:04X}) is in it, so it is left out.", u32::from(*c))
            }
            Self::Web => "web code, or a link that is not in the English text, is in it, so it is left out.".into(),
            Self::NoWords => "there are no words in it, so it is left out.".into(),
            Self::Gaps => "the words in braces have to be the same as in English.".into(),
            Self::Cut(room) => format!("only {room} letters fit here, so the end is cut off."),
            Self::TooLong => "this is far longer than the English text, so the English one shows.".into(),
        }
    }
}

/// Web code would only be shown as it is, but it is no translation.
pub fn web_code(text: &str) -> bool {
    text.split('<').skip(1).any(|rest| rest.starts_with(|c: char| c.is_ascii_alphabetic() || "/!?".contains(c)))
}

/// Addresses of web pages, which must be the ones of the English text.
pub fn links(text: &str) -> impl Iterator<Item = &str> {
    text.split_whitespace()
        .filter(|word| word.contains("://") || word.to_ascii_lowercase().contains("www."))
        .map(|word| word.trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '/'))
}

/// What a text and a page of the guide have in common.
pub fn unfit(english: &str, own: &str) -> Option<Wrong> {
    let words = |text: &str| text.chars().any(char::is_alphabetic);
    if let Some(c) = own.lines().find_map(odd) {
        Some(Wrong::Odd(c))
    } else if web_code(own) && !web_code(english) || links(own).any(|link| !english.contains(link)) {
        Some(Wrong::Web)
    } else {
        (words(english) && !words(own)).then_some(Wrong::NoWords)
    }
}

/// The translation as it is shown, or why the English text shows instead.
pub fn judge(english: &str, own: &str) -> (Option<String>, Option<Wrong>) {
    let Some(room) = ROOMS.get(english) else { return (None, Some(Wrong::Unknown)) };
    if let Some(wrong) = unfit(english, own) {
        return (None, Some(wrong));
    }
    let (wanted, found) = (gaps(english), gaps(own));
    let same = wanted.iter().all(|gap| found.contains(gap)) && found.iter().all(|gap| wanted.contains(gap));
    // More often than in English would let a few letters grow into a page.
    if !same || found.len() > wanted.len() {
        return (None, Some(Wrong::Gaps));
    }
    match *room {
        Room::Fixed(room) if width(own) > room => (Some(cut(own, room)), Some(Wrong::Cut(room))),
        Room::Loose(room) if width(own) > room => (None, Some(Wrong::TooLong)),
        _ => (Some(own.to_string()), None),
    }
}

/// A line that starts with = is English, the next one is its translation.
pub fn read(text: &str) -> File<'_> {
    let mut file = File::default();
    let mut english = None;
    let mut seen = HashSet::new();
    for (index, line) in text.lines().enumerate() {
        let (number, line) = (index + 1, line.trim());
        if let Some(name) = line.strip_prefix("Language:").map(str::trim) {
            match unfit("English", name).filter(|_| !name.is_empty()) {
                Some(wrong) => file.wrong.push((number, wrong)),
                None => file.name = name,
            }
        } else if let Some(answer) = line.strip_prefix("Checked by a person:") {
            file.unchecked = answer.trim().eq_ignore_ascii_case("no");
        } else if let Some(text) = line.strip_prefix("= ") {
            english = Some(text.trim());
        } else if !line.is_empty() && !line.starts_with('#') {
            match english.take() {
                None => file.wrong.push((number, Wrong::Stray)),
                Some(english) if !seen.insert(english) => file.wrong.push((number, Wrong::Again)),
                Some(english) => file.texts.push((number, english, line)),
            }
        }
    }
    file
}

/// The number of the line and what is wrong there.
pub type Lines = Vec<(usize, Wrong)>;
pub type Pages = HashMap<String, (String, String)>;

/// Pages start with "=== TITLE IN THE ENGLISH GUIDE". The first line after that is the new title. A page is
/// used as a whole or not at all, and an empty one is not wrong.
pub fn read_guide(text: &str) -> (Pages, Lines) {
    let (mut pages, mut wrong) = (Pages::new(), Vec::new());
    let lines: Vec<&str> = text.lines().collect();
    let starts: Vec<usize> = (0..lines.len()).filter(|i| lines[*i].starts_with("=== ")).collect();
    for (index, &start) in starts.iter().enumerate() {
        let page = &lines[start + 1..starts.get(index + 1).copied().unwrap_or(lines.len())];
        let name = lines[start][4..].trim();
        let Some(titled) = page.iter().position(|line| !line.trim().is_empty()) else { continue };
        let (title, text) = (page[titled].trim(), page[titled + 1..].join("\n"));
        let text = text.trim_end().trim_matches('\n');
        if text.trim().is_empty() {
            continue;
        }
        let problem = match topics().iter().find(|topic| topic.key == name) {
            None => Some((start, Wrong::NoPage)),
            Some(_) if pages.contains_key(name) => Some((start, Wrong::Again)),
            Some(topic) => page
                .iter()
                .position(|line| odd(line).is_some())
                .and_then(|at| Some((start + 1 + at, Wrong::Odd(odd(page[at])?))))
                .or_else(|| Some((start + 1 + titled, unfit(topic.title, title)?)))
                .or_else(|| (width(title) > MOST_TITLE).then_some((start + 1 + titled, Wrong::TooLong)))
                .or_else(|| Some((start, unfit(&topic.text, text)?))),
        };
        match problem {
            Some((line, why)) => wrong.push((line + 1, why)),
            None => drop(pages.insert(name.into(), (title.into(), text.into()))),
        }
    }
    (pages, wrong)
}

pub fn pieces(text: &str) -> Vec<Piece> {
    let mut found = Vec::new();
    let mut rest = text;
    while let Some((before, after)) = rest.split_once('{') {
        let Some((name, after)) = after.split_once('}') else { break };
        if !before.is_empty() {
            found.push(Piece::Text(before.into()));
        }
        found.push(Piece::Gap(name.into()));
        rest = after;
    }
    if !rest.is_empty() {
        found.push(Piece::Text(rest.into()));
    }
    found
}

pub fn gaps(text: &str) -> Vec<String> {
    pieces(text).into_iter().filter_map(|p| if let Piece::Gap(name) = p { Some(name) } else { None }).collect()
}

/// Codes become names of files and part of the page, so nothing else gets through.
pub fn is_code(text: &str) -> bool {
    (2..=20).contains(&text.len()) && text.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') && text != "template"
}

/// A language file of the person, or nothing when it cannot be one. It may come from anybody, so it only ever
/// gives plain text, and never more than fits.
pub fn read_file(path: &Path) -> Option<String> {
    // Reading something else than a file, such as a pipe, could wait forever, and a link leads elsewhere.
    if !std::fs::symlink_metadata(path).ok()?.is_file() {
        return None;
    }
    let mut bytes = Vec::new();
    std::fs::File::open(path).ok()?.take(MOST_BYTES + 1).read_to_end(&mut bytes).ok()?;
    if bytes.len() as u64 > MOST_BYTES {
        return None;
    }
    Some(text_of(path, bytes).ok()?.replace("\r\n", "\n"))
}

/// Where the person's own language files are.
pub fn folder(data: &Path) -> PathBuf {
    data.join("languages")
}

/// The codes of the person's own files.
pub fn own(folder: &Path) -> Vec<String> {
    let files = std::fs::read_dir(folder).into_iter().flatten().flatten();
    let codes = files.filter_map(|file| file.file_name().to_str()?.strip_suffix(".txt").map(String::from));
    let mut codes: Vec<String> = codes.filter(|code| is_code(code) && code != "en").collect();
    codes.sort();
    codes.truncate(MOST_LANGUAGES);
    codes
}

/// What the Settings page says about a file of the person.
pub struct Examined {
    pub name: String,
    /// How much of it is in use, for a file that is used.
    pub done: Option<String>,
    pub wrong: Vec<String>,
    /// How many lines or pages that is, also when they are not all listed.
    pub count: usize,
}

impl Examined {
    fn unusable(name: String, why: &str) -> Self {
        Self { name, done: None, wrong: vec![why.into()], count: 1 }
    }

    /// What there is to say about the file in one line.
    pub fn verdict(&self) -> String {
        match self.count {
            _ if self.done.is_none() => "This file is not used.".into(),
            0 => "Everything in it can be used.".into(),
            count => format!("Lines that need another look: {count}"),
        }
    }
}

pub fn examine(folder: &Path) -> Vec<Examined> {
    let own = own(folder);
    let files = own.iter().map(|code| format!("{code}.txt"));
    let mut list: Vec<_> = files.map(|name| examine_one(folder, name, examine_words)).collect();
    let others = std::fs::read_dir(folder).into_iter().flatten().flatten();
    let mut others: Vec<String> = others.map(|file| file.file_name().to_string_lossy().into_owned()).collect();
    others.sort();
    let others = others.into_iter().filter(|name| own.iter().all(|code| name.strip_suffix(".txt") != Some(code)));
    list.extend(
        others
            .filter_map(|name| match why_unused(&name, &own) {
                Some(why) => Some(Examined::unusable(visible(&name), &why)),
                None if name.ends_with(".guide.txt") && name != GUIDE_TEMPLATE_FILE => {
                    Some(examine_one(folder, name, examine_guide))
                }
                None => None,
            })
            .take(MOST_LANGUAGES),
    );
    list
}

pub fn examine_one(folder: &Path, name: String, look: fn(&str) -> (String, Lines)) -> Examined {
    const MOST_SHOWN: usize = 20;
    let Some(text) = read_file(&folder.join(&name)) else {
        let why = "This file cannot be used. It has to be plain text, saved as UTF-8, and smaller than 1 MB.";
        return Examined::unusable(name, why);
    };
    let (done, mut problems) = look(&text);
    problems.sort_by_key(|(line, _)| *line);
    let more = problems.len().saturating_sub(MOST_SHOWN);
    let shown = problems.iter().take(MOST_SHOWN);
    let mut wrong: Vec<_> = shown.map(|(line, problem)| format!("line {line}: {}", problem.say())).collect();
    if more > 0 {
        wrong.push(format!("Lines like these that are not listed here: {more}"));
    }
    Examined { name, done: Some(done), wrong, count: problems.len() }
}

pub fn examine_words(text: &str) -> (String, Lines) {
    let file = read(text);
    let (mut done, mut wrong) = (0, file.wrong);
    for (line, english, own) in file.texts {
        let (shown, problem) = judge(english, own);
        done += usize::from(shown.is_some());
        wrong.extend(problem.map(|problem| (line, problem)));
    }
    (format!("{done} of {} texts are translated.", ROOMS.len()), wrong)
}

pub fn examine_guide(text: &str) -> (String, Lines) {
    let (pages, wrong) = read_guide(text);
    (format!("{} of {} pages are translated.", pages.len(), topics().len()), wrong)
}

/// Windows hides the end of a file's name, so names such as es.txt.txt come about easily.
pub fn why_unused(name: &str, own: &[String]) -> Option<String> {
    let known = |code: &str| own.iter().any(|one| one == code) || READY.iter().any(|ready| ready.0 == code);
    if [TEMPLATE_FILE, GUIDE_TEMPLATE_FILE].contains(&name) || name.starts_with('.') || name.ends_with(OLD) {
        return None;
    }
    if let Some(code) = name.strip_suffix(".guide.txt").filter(|code| is_code(code)) {
        return (!known(code))
            .then(|| format!("this guide also needs the words of the window, in the file {code}.txt."));
    }
    let used = name.strip_suffix(".txt").is_some_and(known);
    (!used).then(|| "this name is not used. It has to be the code of a language and .txt, such as es.txt.".into())
}
