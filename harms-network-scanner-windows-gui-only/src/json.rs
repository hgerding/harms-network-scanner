//! Just enough JSON for the settings file, stored snapshots and output.
//! It only ever reads files this program wrote or its owner edited, never data from the network.

use std::fmt::Write;

use crate::check::{Broken, Document, Entry, Raw};

#[derive(Debug, Clone, PartialEq)]
pub enum Json {
    Null,
    Bool(bool),
    Number(f64),
    Text(String),
    List(Vec<Json>),
    /// Keeps the order in which fields were written.
    Object(Vec<(String, Json)>),
}

/// Deeper nesting than this is refused instead of using up the stack.
const MAX_DEPTH: usize = 32;

impl Json {
    pub fn get(&self, key: &str) -> Option<&Json> {
        match self {
            Self::Object(fields) => fields.iter().find(|(name, _)| name == key).map(|(_, value)| value),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        if let Self::Text(text) = self { Some(text) } else { None }
    }

    pub fn as_bool(&self) -> Option<bool> {
        if let Self::Bool(value) = self { Some(*value) } else { None }
    }

    /// A whole number that is not negative and small enough to be exact.
    pub fn as_u64(&self) -> Option<u64> {
        match self {
            Self::Number(n) if *n >= 0.0 && n.fract() == 0.0 && *n <= 9_007_199_254_740_992.0 => Some(*n as u64),
            _ => None,
        }
    }

    pub fn pretty(&self) -> String {
        let mut out = String::new();
        self.write(&mut out, 0);
        out.push('\n');
        out
    }

    fn write(&self, out: &mut String, depth: usize) {
        let line = |out: &mut String, depth: usize| {
            out.push('\n');
            out.extend(std::iter::repeat_n("  ", depth));
        };
        match self {
            Self::Null => out.push_str("null"),
            Self::Bool(value) => out.push_str(if *value { "true" } else { "false" }),
            // JSON has no word for infinity or "not a number".
            Self::Number(n) if n.is_finite() => {
                let _ = write!(out, "{n}");
            }
            Self::Number(_) => out.push_str("null"),
            Self::Text(text) => quote(text, out),
            Self::List(items) if items.is_empty() => out.push_str("[]"),
            Self::List(items) => {
                out.push('[');
                for (index, item) in items.iter().enumerate() {
                    if index > 0 {
                        out.push(',');
                    }
                    line(out, depth + 1);
                    item.write(out, depth + 1);
                }
                line(out, depth);
                out.push(']');
            }
            Self::Object(fields) if fields.is_empty() => out.push_str("{}"),
            Self::Object(fields) => {
                out.push('{');
                for (index, (name, value)) in fields.iter().enumerate() {
                    if index > 0 {
                        out.push(',');
                    }
                    line(out, depth + 1);
                    quote(name, out);
                    out.push_str(": ");
                    value.write(out, depth + 1);
                }
                line(out, depth);
                out.push('}');
            }
        }
    }

    pub fn parse(text: &str) -> Result<Json, String> {
        let mut reader = Reader { text, at: 0 };
        let value = reader.value(0)?;
        reader.space();
        if reader.at < text.len() {
            return Err(reader.wrong("nothing more"));
        }
        Ok(value)
    }
}

/// Reads a file that a person changed by hand: what cannot be read is noted, and reading goes on after it.
struct Loose<'a> {
    reader: Reader<'a>,
    broken: Vec<Broken>,
    inside: Vec<String>,
}

impl Json {
    pub(crate) fn parse_loosely(text: &str) -> Document {
        let mut loose = Loose { reader: Reader { text, at: 0 }, broken: Vec::new(), inside: Vec::new() };
        loose.reader.space();
        if loose.reader.peek().is_none() {
            return Document::default();
        }
        if !loose.reader.take("{") {
            loose.skip();
        }
        let entries = loose.table();
        loose.reader.space();
        if loose.reader.peek().is_some() {
            loose.skip();
        }
        Document { entries, broken: loose.broken }
    }
}

impl Loose<'_> {
    fn line(&self) -> usize {
        self.reader.text[..self.reader.at].matches('\n').count() + 1
    }

    /// Notes the current line and moves to the next one. Returns the line.
    fn skip(&mut self) -> String {
        let (text, at) = (self.reader.text, self.reader.at);
        let start = text[..at].rfind('\n').map_or(0, |n| n + 1);
        let end = text[at..].find('\n').map_or(text.len(), |n| at + n);
        let line = text[start..end].trim().to_string();
        self.broken.push(Broken { line: self.line(), text: line.clone(), inside: self.inside.clone() });
        self.reader.at = end;
        line
    }

    /// The rest of a table, after its opening bracket. A comma too many or too few changes nothing.
    fn table(&mut self) -> Vec<Entry> {
        let mut entries = Vec::new();
        loop {
            self.reader.space();
            let line = self.line();
            match self.reader.peek() {
                None => {
                    // Whatever stood in the missing rest is lost.
                    let text = "the end of the file, where a } is missing".to_string();
                    self.broken.push(Broken { line, text, inside: self.inside.clone() });
                    return entries;
                }
                Some('}') => {
                    self.reader.at += 1;
                    return entries;
                }
                Some(',') => {
                    self.reader.at += 1;
                    continue;
                }
                Some(_) => {}
            }
            let start = self.reader.at;
            let name = self.reader.string().ok().filter(|_| {
                self.reader.space();
                self.reader.take(":")
            });
            if let Some(name) = name {
                self.inside.push(name.clone());
                if let Some(value) = self.value() {
                    entries.push(Entry { name, line, value });
                }
                self.inside.pop();
                continue;
            }
            self.reader.at = start;
            let text = self.skip();
            // The name of a group is wrong, but what is in it still belongs together.
            if text.ends_with('{') && self.inside.len() < MAX_DEPTH {
                let name = text.trim_end_matches(['{', ' ', ':']).trim_matches('"').to_string();
                self.broken.pop();
                self.inside.push(name.clone());
                self.broken.push(Broken { line, text, inside: self.inside.clone() });
                let value = Raw::Table(self.table());
                self.inside.pop();
                entries.push(Entry { name, line, value });
            }
        }
    }

    fn value(&mut self) -> Option<Raw> {
        self.reader.space();
        let start = self.reader.at;
        if self.inside.len() < MAX_DEPTH && self.reader.take("{") {
            return Some(Raw::Table(self.table()));
        }
        let read = self.reader.value(self.inside.len());
        self.reader.space();
        // After a value there is a comma, the end of the group, or the next name.
        let ended = matches!(self.reader.peek(), None | Some(',' | '}' | '"'));
        match read {
            Ok(Json::Bool(value)) if ended => Some(Raw::YesNo(value)),
            Ok(Json::Number(value)) if ended => Some(Raw::Number(value)),
            Ok(Json::Text(value)) if ended => Some(Raw::Text(value)),
            Ok(Json::Null) if ended => Some(Raw::Other("null".into())),
            Ok(_) if ended => Some(Raw::Other("a list".into())),
            _ => {
                self.reader.at = start;
                let (broken, line) = (self.broken.len(), self.line());
                let text = self.skip();
                // A group may end on the same line.
                let rest = &self.reader.text[start..self.reader.at];
                if let Some(end) = rest.find(['}', ',']).filter(|_| !rest.starts_with('"')) {
                    self.reader.at = start + end;
                }
                self.inside.pop();
                self.broken[broken] = Broken { line, text, inside: self.inside.clone() };
                self.inside.push(String::new());
                None
            }
        }
    }
}

fn quote(text: &str, out: &mut String) {
    out.push('"');
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c < ' ' => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

impl From<bool> for Json {
    fn from(value: bool) -> Self {
        Self::Bool(value)
    }
}

impl From<&str> for Json {
    fn from(value: &str) -> Self {
        Self::Text(value.to_string())
    }
}

impl From<String> for Json {
    fn from(value: String) -> Self {
        Self::Text(value)
    }
}

impl From<f64> for Json {
    fn from(value: f64) -> Self {
        Self::Number(value)
    }
}

macro_rules! from_whole_numbers {
    ($($kind:ty),+) => { $(impl From<$kind> for Json {
        fn from(value: $kind) -> Self {
            Self::Number(value as f64)
        }
    })+ };
}
from_whole_numbers!(u16, u32, u64, u128, usize, i64);

impl<T: Into<Json>> From<Option<T>> for Json {
    fn from(value: Option<T>) -> Self {
        value.map_or(Self::Null, Into::into)
    }
}

impl<T: Into<Json>> FromIterator<T> for Json {
    fn from_iter<I: IntoIterator<Item = T>>(items: I) -> Self {
        Self::List(items.into_iter().map(Into::into).collect())
    }
}

/// `object! { "name" => value, ... }`
#[macro_export]
macro_rules! object {
    ($($name:literal => $value:expr),* $(,)?) => {
        $crate::json::Json::Object(vec![$(($name.to_string(), $crate::json::Json::from($value))),*])
    };
}

struct Reader<'a> {
    text: &'a str,
    at: usize,
}

impl Reader<'_> {
    fn wrong(&self, wanted: &str) -> String {
        let line = self.text[..self.at].matches('\n').count() + 1;
        format!("line {line}: expected {wanted}")
    }

    fn peek(&self) -> Option<char> {
        self.text[self.at..].chars().next()
    }

    fn take(&mut self, wanted: &str) -> bool {
        let found = self.text[self.at..].starts_with(wanted);
        if found {
            self.at += wanted.len();
        }
        found
    }

    fn space(&mut self) {
        while matches!(self.peek(), Some(' ' | '\t' | '\r' | '\n')) {
            self.at += 1;
        }
    }

    fn value(&mut self, depth: usize) -> Result<Json, String> {
        if depth > MAX_DEPTH {
            return Err(self.wrong("less nesting"));
        }
        self.space();
        match self.peek() {
            Some('"') => self.string().map(Json::Text),
            Some('{') => {
                self.at += 1;
                let mut fields: Vec<(String, Json)> = Vec::new();
                self.space();
                if self.take("}") {
                    return Ok(Json::Object(fields));
                }
                loop {
                    self.space();
                    let name = self.string()?;
                    if fields.iter().any(|(existing, _)| *existing == name) {
                        return Err(format!("{} (\"{name}\" appears twice)", self.wrong("a new name")));
                    }
                    self.space();
                    if !self.take(":") {
                        return Err(self.wrong("a colon"));
                    }
                    fields.push((name, self.value(depth + 1)?));
                    self.space();
                    if self.take("}") {
                        return Ok(Json::Object(fields));
                    }
                    if !self.take(",") {
                        return Err(self.wrong("a comma or }"));
                    }
                }
            }
            Some('[') => {
                self.at += 1;
                let mut items = Vec::new();
                self.space();
                if self.take("]") {
                    return Ok(Json::List(items));
                }
                loop {
                    items.push(self.value(depth + 1)?);
                    self.space();
                    if self.take("]") {
                        return Ok(Json::List(items));
                    }
                    if !self.take(",") {
                        return Err(self.wrong("a comma or ]"));
                    }
                }
            }
            Some('-' | '0'..='9') => {
                let rest = &self.text[self.at..];
                let end = rest.find(|c: char| !matches!(c, '-' | '+' | '.' | 'e' | 'E' | '0'..='9'));
                let word = &rest[..end.unwrap_or(rest.len())];
                let number =
                    word.parse::<f64>().ok().filter(|n| n.is_finite()).ok_or_else(|| self.wrong("a number"))?;
                self.at += word.len();
                Ok(Json::Number(number))
            }
            _ if self.take("true") => Ok(Json::Bool(true)),
            _ if self.take("false") => Ok(Json::Bool(false)),
            _ if self.take("null") => Ok(Json::Null),
            _ => Err(self.wrong("a value")),
        }
    }

    fn string(&mut self) -> Result<String, String> {
        if !self.take("\"") {
            return Err(self.wrong("text in quotes"));
        }
        let mut out = String::new();
        loop {
            let c = self.peek().ok_or_else(|| self.wrong("a closing quote"))?;
            self.at += c.len_utf8();
            match c {
                '"' => return Ok(out),
                '\\' => {
                    let escape = self.peek().ok_or_else(|| self.wrong("a closing quote"))?;
                    self.at += escape.len_utf8();
                    out.push(match escape {
                        '"' | '\\' | '/' => escape,
                        'n' => '\n',
                        'r' => '\r',
                        't' => '\t',
                        'b' => '\u{8}',
                        'f' => '\u{c}',
                        'u' => {
                            let first = self.hex()?;
                            let code = if (0xD800..0xDC00).contains(&first) && self.take("\\u") {
                                let second = self.hex()?;
                                if !(0xDC00..0xE000).contains(&second) {
                                    return Err(self.wrong("a valid \\u pair"));
                                }
                                0x10000 + ((first - 0xD800) << 10) + (second - 0xDC00)
                            } else {
                                first
                            };
                            char::from_u32(code).ok_or_else(|| self.wrong("a valid \\u code"))?
                        }
                        _ => return Err(self.wrong("a valid escape such as \\\\ or \\n")),
                    });
                }
                c if c < ' ' => return Err(self.wrong("a closing quote on the same line")),
                c => out.push(c),
            }
        }
    }

    fn hex(&mut self) -> Result<u32, String> {
        let digits = self.text.get(self.at..self.at + 4).filter(|d| d.bytes().all(|b| b.is_ascii_hexdigit()));
        let value =
            digits.and_then(|d| u32::from_str_radix(d, 16).ok()).ok_or_else(|| self.wrong("four hex digits"))?;
        self.at += 4;
        Ok(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_is_written_reads_back() {
        let value = object! {
            "text" => "a \"b\" \\ \n\t\u{1} é 🦀", "n" => 1.25, "big" => 137_438_953_472u64, "none" => None::<u16>,
            "list" => [1u16, 2].into_iter().collect::<Json>(), "empty" => object! {}, "yes" => true,
        };
        assert_eq!(Json::parse(&value.pretty()), Ok(value));
    }

    #[test]
    fn reads_escapes_and_spacing() {
        assert_eq!(
            Json::parse(" [ \"\\u00e9\\ud83e\\udd80\\/\" , -1.5e2 ] ").unwrap().pretty(),
            "[\n  \"é🦀/\",\n  -150\n]\n"
        );
    }

    #[test]
    fn mistakes_name_the_line() {
        assert_eq!(Json::parse("{\n\"a\": 1\n\"b\": 2}").unwrap_err(), "line 3: expected a comma or }");
        let deep = "[".repeat(100_000);
        for text in [
            "",
            "{",
            "[1,]",
            "{\"a\":1,\"a\":2}",
            "\"\\ud800\"",
            "\"\\u12é\"",
            "1 2",
            "tru",
            "\"a",
            "\"\\",
            "--1",
            "1e999",
            &deep,
        ] {
            assert!(Json::parse(text).is_err(), "{:.20}", text);
        }
    }
}
