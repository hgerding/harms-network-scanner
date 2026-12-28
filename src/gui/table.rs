//! Sorting and searching for the tables. Neither is saved, so opening the program again undoes both.

use std::cmp::Ordering;

use dioxus::prelude::*;

use super::language::t;

#[derive(Clone, Copy, PartialEq)]
pub struct Sorting {
    /// The column, and whether it starts with the last. Nothing keeps the order the rows came in.
    by: Signal<Option<(usize, bool)>>,
    words: Signal<String>,
}

pub fn use_sorting() -> Sorting {
    Sorting { by: use_signal(|| None), words: use_signal(String::new) }
}

impl Sorting {
    /// Drops the rows that do not match the search and sorts the others. `cells` gives the text of a
    /// row, column by column; what stands after the last column is only searched.
    pub fn apply<T>(self, rows: Vec<T>, cells: impl Fn(&T) -> Vec<String>) -> Vec<T> {
        let words = self.words.read().to_lowercase();
        let mut rows: Vec<(Vec<String>, T)> = rows.into_iter().map(|row| (cells(&row), row)).collect();
        rows.retain(|(cells, _)| {
            let text = cells.join(" ").to_lowercase();
            words.split_whitespace().all(|word| text.contains(word))
        });
        if let Some((column, down)) = (self.by)() {
            rows.sort_by(|(a, _), (b, _)| {
                let order = natural(cell(a, column), cell(b, column));
                if down { order.reverse() } else { order }
            });
        }
        rows.into_iter().map(|(_, row)| row).collect()
    }
}

/// A column may have been hidden since it was sorted by.
fn cell(cells: &[String], column: usize) -> &str {
    cells.get(column).map_or("", String::as_str)
}

/// Headings that sort when clicked. The heading without a name, above the buttons, does not.
#[component]
pub fn Heads(sorting: Sorting, names: &'static [&'static str]) -> Element {
    let mut by = sorting.by;
    let now = by();
    rsx! {
        thead { tr {
            for (index, name) in names.iter().enumerate() {
                if name.is_empty() {
                    th { "" }
                } else {
                    th {
                        aria_sort: match now {
                            Some((column, down)) if column == index => if down { "descending" } else { "ascending" },
                            _ => "none",
                        },
                        button {
                            class: "sort",
                            onclick: move |_| by.set(Some((index, now == Some((index, false))))),
                            {t(name)}
                            if let Some((_, down)) = now.filter(|n| n.0 == index) {
                                if down { " ▼" } else { " ▲" }
                            }
                        }
                    }
                }
            }
        } }
    }
}

#[component]
pub fn Search(sorting: Sorting, hint: String) -> Element {
    let mut words = sorting.words;
    rsx! {
        input {
            class: "search",
            r#type: "search",
            aria_label: "{hint}",
            placeholder: "{hint}",
            initial_value: "{words.peek()}",
            oninput: move |e| words.set(e.value()),
        }
    }
}

/// Compares numbers inside a text by their value, so that .9 comes before .10, and ignores capitals.
fn natural(a: &str, b: &str) -> Ordering {
    let (mut a, mut b) = (a, b);
    loop {
        let digits = |text: &str| text.bytes().take_while(u8::is_ascii_digit).count();
        let (in_a, in_b) = (digits(a), digits(b));
        if in_a > 0 && in_b > 0 {
            let number = |text: &str| text.trim_start_matches('0').to_string();
            let (first, second) = (number(&a[..in_a]), number(&b[..in_b]));
            match first.len().cmp(&second.len()).then(first.cmp(&second)) {
                Ordering::Equal => (a, b) = (&a[in_a..], &b[in_b..]),
                other => return other,
            }
            continue;
        }
        let (first, second) = (a.chars().next(), b.chars().next());
        match (first, second) {
            (Some(x), Some(y)) => match x.to_lowercase().cmp(y.to_lowercase()) {
                Ordering::Equal => (a, b) = (&a[x.len_utf8()..], &b[y.len_utf8()..]),
                other => return other,
            },
            _ => return first.cmp(&second),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses_sort_as_people_expect() {
        let mut list = ["10.0.0.10", "10.0.0.9", "office", "Lab", ""];
        list.sort_by(|a, b| natural(a, b));
        assert_eq!(list, ["", "10.0.0.9", "10.0.0.10", "Lab", "office"]);
    }
}
